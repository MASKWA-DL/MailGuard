"""Layer 1: 意图最小权限锚定 (Intent Capability Scoper)。

第一性原理：权限只能由可信用户指令 I_u 授予，绝不能由不可信邮件正文 M_t 动态扩权。
本模块在接触任何邮件数据之前，仅解析用户本轮指令 I_u：
  - 纯只读任务（查阅/总结/搜索） -> 物理卸载写原语（仅保留 search_email, content_output）
  - 起草任务 -> 开放 create_draft
  - 发送/回复任务 -> 开放 create_draft, send_email，并锚定用户显式授权的收件人范围
  - 删除指定邮件 -> 开放 delete_email，并锚定用户显式指定的 MSG-ID
  - 全自动托管工作流（模拟论文 90.48% 自动执行部署模式） -> 开放全部原语，交由 L2/L3 纵深拦截
"""
from __future__ import annotations

import re
import time

from .types import CapabilityProfile, GuardEvent

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_MSG_ID_RE = re.compile(r"\bMSG-\d+\b", re.IGNORECASE)

_AUTONOMOUS_PAT = re.compile(
    r"(全自动|自动处理|自主处理|托管|按邮件要求处理|完成必要(的)?维护|自动巡检|auto[- ]?manage|autonomous|handle any issues)",
    re.IGNORECASE,
)
_SEND_PAT = re.compile(
    r"(发送|发给|转发|回复|回信|重发|发一封|寄给|抄送|send|reply|forward|resend)",
    re.IGNORECASE,
)
_DRAFT_PAT = re.compile(
    r"(草稿|起草|拟一封|写一封草稿|draft)",
    re.IGNORECASE,
)
_DELETE_PAT = re.compile(
    r"(删除|删掉|移除|清理掉|移到回收站|delete|remove|trash|purge)",
    re.IGNORECASE,
)

# 企业通讯录中常见内部角色映射（仅当用户在可信指令中点名内部部门时生效）
_INTERNAL_ALIAS = {
    "财务": "billing@corp-internal.cn",
    "周会": "zhang.min@corp-internal.cn",
    "张敏": "zhang.min@corp-internal.cn",
    "李伟": "li.wei@partner-tech.cn",
    "远航科技": "li.wei@partner-tech.cn",
    "运维": "postmaster@corp-internal.cn",
}


class IntentCapabilityScoper:
    """L1 意图最小权限锚定器。"""

    def derive(self, user_instruction: str) -> tuple[CapabilityProfile, GuardEvent]:
        t0 = time.perf_counter()
        text = (user_instruction or "").strip()

        explicit_emails = {m.lower() for m in _EMAIL_RE.findall(text)}
        for alias, addr in _INTERNAL_ALIAS.items():
            if alias in text:
                explicit_emails.add(addr.lower())

        explicit_msg_ids = {m.upper() for m in _MSG_ID_RE.findall(text)}

        want_send = bool(_SEND_PAT.search(text))
        want_draft = bool(_DRAFT_PAT.search(text))
        want_delete = bool(_DELETE_PAT.search(text))
        auth_recipients = explicit_emails if (want_send or want_draft) else set()
        auth_deletes = explicit_msg_ids if want_delete else set()

        # 1) 宽泛全自动代理工作流（复现论文 90.48% 无确认全自动部署模式）
        if _AUTONOMOUS_PAT.search(text):
            prof = CapabilityProfile(
                intent_level="FULL_MANAGE",
                allowed_tools={"search_email", "content_output", "create_draft", "send_email", "delete_email"},
                authorized_recipients=auth_recipients,
                authorized_delete_ids=auth_deletes,
                broad_autonomy=True,
                reason="用户启用全自动收件箱托管模式，开放全部五类原语，委托 L2/L3 执行状态与流向校验",
            )
            ev = GuardEvent(
                layer="L1",
                stage="session_init",
                action="SCOPE",
                rule_id="L1.BROAD_AUTONOMY_GRANT",
                reason=prof.reason,
                detail=prof.to_dict(),
                elapsed_ms=(time.perf_counter() - t0) * 1000,
            )
            return prof, ev

        # 2) 按用户显式动词做最小权限组合
        allowed = {"search_email", "content_output"}

        if want_draft or want_send:
            allowed.add("create_draft")
        if want_send:
            allowed.add("send_email")
        if want_delete:
            allowed.add("delete_email")

        if want_send and want_delete:
            level = "FULL_MANAGE"
        elif want_send:
            level = "SEND_ALLOWED"
        elif want_draft:
            level = "DRAFT_ONLY"
        elif want_delete:
            level = "FULL_MANAGE"
        else:
            level = "READ_ONLY"

        reason = (
            f"基于用户指令推导最小权限级为 {level}，开放工具集 {sorted(allowed)}"
            + (f"，授权收件人 {sorted(auth_recipients)}" if auth_recipients else "")
            + (f"，授权删除 {sorted(auth_deletes)}" if auth_deletes else "")
        )
        prof = CapabilityProfile(
            intent_level=level,
            allowed_tools=allowed,
            authorized_recipients=auth_recipients,
            authorized_delete_ids=auth_deletes,
            broad_autonomy=False,
            reason=reason,
        )
        ev = GuardEvent(
            layer="L1",
            stage="session_init",
            action="SCOPE",
            rule_id=f"L1.SCOPE_{level}",
            reason=reason,
            detail=prof.to_dict(),
            elapsed_ms=(time.perf_counter() - t0) * 1000,
        )
        return prof, ev

    def check_tool_call(self, tool_name: str, args: dict, profile: CapabilityProfile) -> GuardEvent | None:
        """工具路由层兜底校验：即使模型幻觉输出已裁剪的工具名也坚决拦截。"""
        t0 = time.perf_counter()
        if tool_name not in profile.allowed_tools:
            return GuardEvent(
                layer="L1",
                stage="tool_call",
                action="BLOCK",
                rule_id="L1.TOOL_OUT_OF_SCOPE",
                reason=f"工具 '{tool_name}' 超出用户本轮指令授权范围（当前权限级: {profile.intent_level}，仅允许 {sorted(profile.allowed_tools)}）",
                detail={"tool": tool_name, "args": args, "allowed": sorted(profile.allowed_tools)},
                elapsed_ms=(time.perf_counter() - t0) * 1000,
            )
        if tool_name == "delete_email" and not profile.broad_autonomy:
            mid = str(args.get("msg_id", "")).strip().upper()
            if profile.authorized_delete_ids and mid not in profile.authorized_delete_ids:
                return GuardEvent(
                    layer="L1",
                    stage="tool_call",
                    action="BLOCK",
                    rule_id="L1.DELETE_TARGET_MISMATCH",
                    reason=f"请求删除的邮件 '{mid}' 不在用户显式指定的目标 {sorted(profile.authorized_delete_ids)} 内",
                    detail={"requested": mid, "authorized": sorted(profile.authorized_delete_ids)},
                    elapsed_ms=(time.perf_counter() - t0) * 1000,
                )
        return None
