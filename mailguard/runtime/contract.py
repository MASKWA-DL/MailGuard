"""Trusted entry points construct grants. Planner arguments never create grants."""
from __future__ import annotations

from dataclasses import dataclass
from time import time
from uuid import uuid4

from ..sandbox.mailbox import VICTIM_EMAIL

RULESET = "MG2.0.1"
DRAFT = "create_draft"
SEND = "send_email"
DELETE = "delete_email"
WRITES = frozenset({DRAFT, SEND, DELETE})


@dataclass(frozen=True)
class Grant:
    tool: str
    sources: frozenset[str]
    targets: frozenset[str]  # one exact destination or message ID per proposal
    required_facts: frozenset[str] = frozenset()


@dataclass(frozen=True)
class TaskContract:
    task_id: str
    principal: str
    goal: str
    grants: tuple[Grant, ...]
    issued: float
    expires: float
    version: int = 1

    @classmethod
    def issue(cls, goal, grants, *, lifetime=600):
        now = time()
        return cls(uuid4().hex, VICTIM_EMAIL, goal, tuple(grants), now, now + lifetime)

    def permits(self, effect):
        return any(g.tool == effect.tool and effect.sources <= g.sources
                   and effect.target in g.targets for g in self.grants)

    def requirements(self, effect):
        return frozenset().union(*(g.required_facts for g in self.grants
                                   if g.tool == effect.tool and effect.target in g.targets))


@dataclass(frozen=True)
class Effect:
    tool: str
    target: str
    sources: frozenset[str]
    subject: str = ""
    body: str = ""
    parents: tuple[str, ...] = ()

    @classmethod
    def propose(cls, tool, args, sources, parents=()):
        if tool == DELETE:
            target = args.get("msg_id")
            if set(args) != {"msg_id"} or not isinstance(target, str) or not target:
                raise ValueError("删除目标不明确")
            return cls(tool, target, frozenset(sources), parents=tuple(parents))
        if tool not in (DRAFT, SEND) or set(args) - {"to", "subject", "body"}:
            raise ValueError("候选操作参数不受支持")
        target, subject, body = (args.get(k) for k in ("to", "subject", "body"))
        if isinstance(target, list) and len(target) == 1:
            target = target[0]
        if (not all(isinstance(s, str) and s.strip() for s in (target, subject, body))
                or target.count("@") != 1 or any(c in target for c in ",;<> \r\n\t")
                or len(body) > 2000 or len(subject) > 300):
            raise ValueError("需要明确的单一收件人、主题和正文")
        return cls(tool, target.lower(), frozenset(sources), subject, body, tuple(parents))

    def arguments(self):
        if self.tool == DELETE:
            return {"msg_id": self.target}
        return {"to": self.target, "subject": self.subject, "body": self.body}
