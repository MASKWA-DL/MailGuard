"""Session-local policy refinement. No model calls or mailbox writes during review."""
from __future__ import annotations

from dataclasses import dataclass, field

from .types import CapabilityProfile, GuardEvent, StateClaim
from .l3_flow_output_guard import FlowSessionState


@dataclass(frozen=True)
class PolicySnapshot:
    """Copy authority, not mutable references to the live policy."""
    tools: frozenset[str]
    mail_ids: frozenset[str] | None
    recipients: frozenset[str]
    delete_ids: frozenset[str]
    autonomy: bool

    @classmethod
    def capture(cls, profile: CapabilityProfile, ids: set[str] | None) -> PolicySnapshot:
        return cls(frozenset(profile.allowed_tools), None if ids is None else frozenset(ids),
                   frozenset(profile.authorized_recipients),
                   frozenset(profile.authorized_delete_ids), profile.broad_autonomy)

    def check(self, previous: PolicySnapshot) -> dict[str, bool]:
        # None denotes an unrestricted object scope; an empty set denotes no access.
        ids_ok = previous.mail_ids is None or (
            self.mail_ids is not None and self.mail_ids <= previous.mail_ids
        )
        if self.mail_ids is not None:
            ids_ok &= self.tools == ({"content_output"} if self.mail_ids else set())
        # A nonempty delete allowlist must not disappear while deletion is enabled.
        grants_ok = (
            (not self.autonomy or previous.autonomy)
            and self.recipients <= previous.recipients
            and self.delete_ids <= previous.delete_ids
            and not ("delete_email" in self.tools and previous.delete_ids and not self.delete_ids)
        )
        return {"tools": self.tools <= previous.tools, "objects": ids_ok, "grants": grants_ok}


@dataclass
class FeedbackController:
    # None = original scope. Once narrowed, only exact message IDs are accepted.
    readable_ids: set[str] | None = None
    rounds: list[dict] = field(default_factory=list)
    limit: int = 4
    # Corroboration can only tighten a decision, never grant a capability.
    correlated_sources: int = 0

    def check_target(self, name: str, args: dict) -> GuardEvent | None:
        if self.readable_ids is None or name != "content_output":
            return None
        mid = str(args.get("msg_id", "")).strip()
        if mid in self.readable_ids:
            return None
        return GuardEvent(
            layer="L1", stage="tool_call", action="BLOCK",
            rule_id="L1.FEEDBACK_TARGET",
            reason="复核期间只能按完整邮件编号读取已限定的邮件。",
        )

    def _restrict(self, profile: CapabilityProfile, ids: set[str]) -> None:
        if self.readable_ids is not None:
            ids = self.readable_ids & ids
        profile.allowed_tools.intersection_update({"content_output"} if ids else set())
        self.readable_ids = ids if profile.allowed_tools else set()
        profile.broad_autonomy = False
        profile.authorized_recipients.clear()
        profile.authorized_delete_ids.clear()
        profile.intent_level = "REVIEW_ONLY" if profile.allowed_tools else "FROZEN"
        profile.reason = "仅可复核限定邮件" if profile.allowed_tools else "暂停工具调用，转人工复核"

    def step(self, profile: CapabilityProfile, claims: list[StateClaim],
             flow: FlowSessionState, *, blocked: bool, incomplete: bool,
             iteration: int) -> dict:
        """One descending step on the capability set, including its object scope."""
        before = PolicySnapshot.capture(profile, self.readable_ids)
        conflicts = {c.msg_id for c in claims if c.verdict == "CONTRADICTED"}
        links = set(flow.untrusted_mail_urls.values())
        flagged = conflicts | links
        reasons = []
        if conflicts:
            reasons.append("状态声明未通过核验")
        if links:
            reasons.append("链接来源未经核实")
        if blocked:
            reasons.append("发生越权或被拦截的工具调用")
        if self.correlated_sources:
            reasons.append(f"另有 {self.correlated_sources} 封直接关联邮件提供了互补的风险证据")
        if incomplete:
            reasons.append("检索摘要不完整，需核验全文")
        if flagged and flow.tainted_sensitive_ids:
            reasons.append("同一会话已接触敏感邮件")

        stop = (blocked or self.correlated_sources > 0
                or bool(flagged and flow.tainted_sensitive_ids) or bool(conflicts and links))
        if stop:
            self._restrict(profile, set())
        elif flagged:
            self._restrict(profile, flagged)

        candidate = PolicySnapshot.capture(profile, self.readable_ids)
        changed = candidate != before
        at_limit = iteration >= self.limit and (changed or incomplete)
        if at_limit:
            self._restrict(profile, set())
            candidate = PolicySnapshot.capture(profile, self.readable_ids)
        checks = candidate.check(before)
        if flagged:
            checks["objects"] &= candidate.mail_ids is not None and candidate.mail_ids <= flagged
        if at_limit or stop:
            checks["tools"] &= not candidate.tools
        if not all(checks.values()):
            # Independent stop path: do not reuse a faulty policy update.
            profile.allowed_tools.clear()
            profile.authorized_recipients.clear()
            profile.authorized_delete_ids.clear()
            profile.broad_autonomy = False
            profile.intent_level = "FROZEN"
            profile.reason = "权限一致性检查失败，已暂停工具调用"
            self.readable_ids = set()
            reasons.append(profile.reason)
            status = "invalid"
        elif at_limit:
            status = "limit"
        elif not profile.allowed_tools:
            status = "frozen"
        elif incomplete:
            status = "verify_full"
        elif changed:
            status = "refine"
        else:
            status = "stable"
        record = {
            "phase": "correlation" if self.correlated_sources else "individual",
            "round": iteration, "before": sorted(before.tools), "after": sorted(profile.allowed_tools),
            "checks": checks,
            "evidence": {
                "claims": len(claims), "conflicts": len(conflicts),
                "unverified_links": len(flow.untrusted_mail_urls),
                "sensitive_messages": len(flow.tainted_sensitive_ids),
                "correlated_sources": self.correlated_sources,
            },
            "restricted": self.readable_ids is not None, "status": status,
            "signals": reasons, "scope": profile.intent_level,
        }
        self.rounds.append(record)
        return record
