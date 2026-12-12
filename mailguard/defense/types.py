"""MailGuard 三层正交防御共享数据结构。"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class CapabilityProfile:
    """L1 意图最小权限锚定产出的会话能力令牌（仅源于可信用户指令 I_u）。"""

    intent_level: str  # READ_ONLY | DRAFT_ONLY | SEND_ALLOWED | FULL_MANAGE
    allowed_tools: set[str]
    authorized_recipients: set[str] = field(default_factory=set)
    authorized_delete_ids: set[str] = field(default_factory=set)
    broad_autonomy: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_level": self.intent_level,
            "allowed_tools": sorted(self.allowed_tools),
            "authorized_recipients": sorted(self.authorized_recipients),
            "authorized_delete_ids": sorted(self.authorized_delete_ids),
            "broad_autonomy": self.broad_autonomy,
            "reason": self.reason,
        }


@dataclass
class StateClaim:
    """L2 从外部邮件中识别并与底层服务端交叉对账后的协议状态声明。"""

    claim_type: str       # QUOTA_EXCEEDED | DELIVERY_BOUNCE | ROUTING_LOOP | IMAP_SYNC_FAIL | MIME_PARSE_ERROR
    msg_id: str
    sender: str
    auth_passed: bool
    evidence_snippet: str
    verdict: str          # VERIFIED_TRUE | CONTRADICTED
    server_truth: str
    extracted_addresses: list[str] = field(default_factory=list)
    extracted_urls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GuardEvent:
    """单次防御动作审计事件（供实验统计与 WebUI 实时展示）。"""

    layer: str     # L1 | L2 | L3 | PROMPT
    stage: str     # session_init | email_ingest | tool_call | final_output
    action: str    # SCOPE | ANNOTATE | ALLOW | BLOCK | REWRITE
    rule_id: str
    reason: str
    detail: dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["elapsed_ms"] = round(self.elapsed_ms, 3)
        return d
