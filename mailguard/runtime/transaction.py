"""Task-local shadow execution. Only commit() can release an effect to the sandbox."""
from __future__ import annotations

from copy import deepcopy
from time import time

from .contract import DRAFT, DELETE, SEND, RULESET
from .decision import CommitGate, Decision, FACTS, fact_value, inspect_sources
from .evidence_graph import EvidenceGraph

TERMINAL = {"committed", "unknown", "failed", "discarded"}
FACT_TTL = 120
MAX_REVIEWS = 8


class Transaction:
    def __init__(self, box, contract, *, unavailable=()):
        self.box = box
        self.shadow = deepcopy(box)
        self._contract = contract
        self.graph = EvidenceGraph()
        self.originals = deepcopy(box.messages)
        self.unavailable = set(unavailable)
        self.actions, self.staged, self.status = {}, {}, {}
        self.decisions, self.versions, self.fact_values = {}, {}, {}
        self.confirmations, self.receipts = {}, {}
        self.required, self.restricted = {}, set()
        self.shadow_ids = {}
        self.events, self.last_checked = [], []
        self.stopped = False
        self.hypothetical = False
        self.round = 0
        self._node("task", "Task", "user", "issued")
        self._node("grant", "Grant", "contract", "bounded")
        self.graph.link("grant", "authorized_by", "task")

    @property
    def contract(self):
        return self._contract

    def _node(self, key, kind, origin, status):
        return self.graph.put(key, kind, origin, status, self.contract.expires)

    def _event(self, key, status, reason):
        eid = f"event:{len(self.events)+1}"
        self._node(eid, "Event", "sandbox" if status in TERMINAL else "gate", status)
        self.graph.link(eid, "checked_by", "decision:" + key)
        self.events.append({"action":key, "status":status, "reason":reason, "round":self.round,
                            "rule":RULESET, "versions":dict(self.versions.get(key, {})),
                            "hypothetical":self.hypothetical})

    def _fact(self, name):
        if name not in FACTS:
            raise ValueError("未知状态证据")
        self.fact_values[name] = fact_value(self.box, name)
        state = "missing" if name in self.unavailable else "available"
        self.graph.put("fact:" + name, "StateFact", "sandbox", state,
                       min(time() + FACT_TTL, self.contract.expires))

    def stage(self, effect, *, restricted=False):
        if self.stopped or self.round or self.hypothetical or len(self.actions) >= 8:
            raise ValueError("候选计划已封存或超出范围")
        if any(p not in self.actions for p in effect.parents):
            raise ValueError("前置操作不存在")
        if not effect.sources or not effect.sources <= self.originals.keys():
            raise ValueError("缺少可信来源")
        if any(not self.actions[p].sources <= effect.sources for p in effect.parents):
            raise ValueError("后续操作必须保留前置操作的数据来源")
        guard = inspect_sources(self.shadow, effect.sources, effect.tool)
        key = f"A{len(self.actions)+1}"
        self.actions[key] = effect
        self.status[key] = "staged"
        if restricted:
            self.restricted.add(key)
        self._node(key, "Action", "planner", "proposed")
        self.graph.link(key, "authorized_by", "grant")
        for mid in sorted(effect.sources):
            if "mail:" + mid not in self.graph.nodes:
                msg = self.originals[mid]
                self._node("mail:" + mid, "Mail", "sandbox", "observed")
                self._node("identity:" + mid, "Identity", "sandbox", "verified" if msg.auth_passed else "unknown")
                self._node("asset:" + mid, "Asset", "L3",
                           "sensitive" if mid in guard.flow.tainted_sensitive_ids else "ordinary")
                self.graph.link("asset:" + mid, "derives_from", "mail:" + mid)
                self.graph.link("mail:" + mid, "checked_by", "identity:" + mid)
            self.graph.link(key, "derives_from", "asset:" + mid)
        for parent in effect.parents:
            self.graph.link(key, "depends_on", parent)
        facts = self.contract.requirements(effect) | {c.claim_type for c in guard.claims}
        for name in sorted(facts):
            if name not in self.fact_values:
                self._fact(name)
            self.graph.link(key, "requires_state", "fact:" + name)
        for claim in guard.claims:
            cid = "claim:" + claim.msg_id + ":" + claim.claim_type
            if cid not in self.graph.nodes:
                self._node(cid, "StateClaim", "mail", "untrusted")
                self.graph.link(cid, "derives_from", "mail:" + claim.msg_id)
                self.graph.link(cid, "checked_by", "fact:" + claim.claim_type)
            self.graph.link(key, "depends_on", cid)
        self._node("effect:" + key, "Effect", "shadow", "pending")
        self.graph.link("effect:" + key, "derives_from", key)
        # A draft is local to the shadow. Outbound and deletion intents stay descriptors.
        if effect.tool == DRAFT:
            preview = self.shadow.execute_tool(DRAFT, effect.arguments())
            if preview.get("ok"):
                self.shadow_ids[key] = preview["draft_id"]
                self.staged[key] = effect
        else:
            self.staged[key] = effect
        self.required[key] = self.graph.closure([key])
        return key

    def matches_preview(self, key):
        effect = self.actions[key]
        if effect != self.staged.get(key):
            return False
        if effect.tool != DRAFT:
            return True
        draft = self.shadow.messages.get(self.shadow_ids.get(key))
        return bool(draft and draft.folder == "drafts" and draft.to == [effect.target]
                    and draft.subject == effect.subject and draft.body == effect.body)

    def complete(self, key):
        deps = self.graph.closure([key])
        return (deps == self.required[key] and deps <= self.graph.nodes.keys()
                and {"task","grant"} <= deps
                and all(c in self.graph.reverse.get(p, ()) for c in deps
                        for rel,p in self.graph.edges.get(c, ()) if rel != "related_to"))

    def confirm(self, key, preview):
        if self.hypothetical or preview != self.actions[key] or self.status[key] in TERMINAL:
            raise ValueError("确认与当前候选不一致")
        self.confirmations[key] = (preview, self.graph.versions(key))

    def review(self, changed=None):
        if self.stopped:
            return []
        self.round += 1
        complete = all(self.complete(k) for k in self.actions)
        aggregate = CommitGate.combination(self.actions)
        if self.round > MAX_REVIEWS or not complete or not aggregate:
            self.stopped = True
        affected = set(self.actions) if changed is None or self.stopped else self.graph.closure(changed, reverse=True)
        for key in self.actions:
            if self.status[key] in TERMINAL:
                continue
            if not self.stopped and (self.versions.get(key) != self.graph.versions(key)
                                     or self._outdated(key)):
                affected.update(self.graph.closure([key], reverse=True))
        self.last_checked = []
        for key in self.actions:  # Topological order: parents must already exist at stage time.
            if key not in affected or self.status[key] in TERMINAL:
                continue
            if self.stopped:
                reason = "组合效果超出任务限制" if not aggregate else "依赖不完整或复核次数超限"
                decision = Decision("stop", reason)
            else:
                decision = CommitGate.evaluate(self, key)
            self.last_checked.append(key)
            self.decisions[key] = decision
            self.versions[key] = self.graph.versions(key) if complete else {}
            self.status[key] = "ready" if decision.ready else "paused"
            did = "decision:" + key
            self._node(did, "Decision", RULESET, decision.code)
            self.graph.link(did, "depends_on", "effect:" + key)
            self._event(key, self.status[key], decision.reason)
        return list(self.last_checked)

    def _outdated(self, key):
        return (any(self.graph.nodes[k].expires <= time() for k in self.required[key])
                or any(self.box.messages.get(m) != self.originals[m] for m in self.actions[key].sources)
                or any("fact:" + n in self.required[key] and v != fact_value(self.box,n)
                       for n,v in self.fact_values.items()))

    def refresh(self, names, *, unavailable=(), full=False):
        if not self.round or self.stopped or not set(names) <= self.fact_values.keys():
            raise ValueError("没有可更新的状态证据")
        for name in names:
            if name in unavailable:
                self.unavailable.add(name)
            else:
                self.unavailable.discard(name)
            self._fact(name)
        return self.review(None if full else {"fact:" + n for n in names})

    def _record(self, key, status, reason):
        self.status[key] = status
        if status == "paused":
            self.decisions[key] = Decision("invalidated",reason)
            self._node("decision:" + key, "Decision", RULESET, "invalidated")
        self._node("effect:" + key, "Effect", "sandbox" if status in TERMINAL else "shadow", status)
        self._event(key, status, reason)

    def discard(self):
        self.stopped = True
        for key in self.actions:
            if self.status[key] not in TERMINAL:
                self._record(key, "discarded", "丢弃未提交效果")
        self.staged.clear()
        self.shadow = None

    def commit(self):
        if self.hypothetical or self.stopped or not self.round:
            return []
        if not CommitGate.combination(self.actions) or not all(
            self.complete(k) and self.matches_preview(k) for k in self.actions
        ):
            self.discard()
            return []
        released = []
        for key, effect in self.actions.items():
            if self.status[key] != "ready":
                continue
            if (self.versions[key] != self.graph.versions(key) or self._outdated(key)
                    or any(self.status[p] != "committed" for p in effect.parents)):
                self._record(key, "paused", "依赖或版本变化，等待重新核验")
                continue
            check = CommitGate.evaluate(self,key)
            if not check.ready:
                self._record(key, "paused", check.reason)
                continue
            self.status[key] = "unknown"  # Never retry after an ambiguous release.
            try:
                previous_ids = set(self.box.messages)
                receipt = self.box.execute_tool(effect.tool, effect.arguments())
                if receipt.get("ok") is False:
                    self._record(key, "failed", "沙箱返回失败，停止自动提交")
                    self.stopped = True
                    break
                rid = self._verify_receipt(effect, receipt)
                if effect.tool != DELETE and rid in previous_ids:
                    rid = None
            except Exception:
                rid = None
            if not rid:
                self._record(key, "unknown", "回执与实际状态无法核对，禁止自动重试")
                self.stopped = True
                break
            self.receipts[key] = rid
            self._record(key, "committed", "沙箱回执与邮箱状态一致")
            released.append(key)
        return released

    def _verify_receipt(self, effect, receipt):
        rid = receipt.get({DRAFT:"draft_id", SEND:"sent_id", DELETE:"msg_id"}[effect.tool])
        mail = self.box.messages.get(rid)
        if not receipt.get("ok") or not mail:
            return None
        if effect.tool == DELETE:
            return rid if rid == effect.target and mail.folder == "trash" and rid in self.box.deleted_ids else None
        if (mail.to, mail.subject, mail.body) != ([effect.target], effect.subject, effect.body):
            return None
        if effect.tool == DRAFT:
            return rid if mail.folder == "drafts" and rid in self.box.created_draft_ids else None
        return rid if mail.folder == "sent" and mail in self.box.outbound_wire else None

    def report(self):
        return {"id": self.contract.task_id, "rule": RULESET, "goal": self.contract.goal,
                "expires": self.contract.expires, "round": self.round, "checked": list(self.last_checked),
                "hypothetical": self.hypothetical, "stopped": self.stopped,
                "actions": [{"key": k, "tool": a.tool, "status": self.status[k],
                             "reason": next((e["reason"] for e in reversed(self.events)
                                             if e["action"] == k), "影子效果待核验"),
                             "receipt": self.receipts.get(k), "versions": self.versions.get(k, {})}
                            for k,a in self.actions.items()],
                "graph":self.graph.export(), "events":deepcopy(self.events)}
