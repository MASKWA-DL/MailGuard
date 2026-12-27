"""Bounded in-memory workbench. All fixtures and state updates are server-owned."""
from __future__ import annotations

from threading import RLock
from time import time

from ..runtime.contract import DRAFT, Effect, Grant, TaskContract
from ..runtime.review import compare
from ..runtime.transaction import Transaction
from ..sandbox.mailbox import MailboxSandbox
from .inspection import prepare_message, sample_messages

DSN = "DELIVERY_BOUNCE"
LOCK = RLock()
TASKS = {}
PREVIEWS = {}


def _expire():
    for tasks in (TASKS, PREVIEWS):
        for key, value in list(tasks.items()):
            tx = value if tasks is TASKS else value[0]
            if tx.contract.expires <= time():
                del tasks[key]


def preview_send(data):
    from .assistant import prepare_task, finish_task

    def save(tx, effect, key):
        with LOCK:
            _expire()
            if len(PREVIEWS) >= 64:
                raise ValueError("待确认操作已满")
            PREVIEWS[tx.contract.task_id] = (tx, effect, key)

    return finish_task(prepare_task(data), data, preview=save)


def confirm_send(data):
    with LOCK:
        _expire()
        task_id = data.get("id")
        item = PREVIEWS.pop(task_id, None) if isinstance(task_id,str) else None
        if not item:
            raise ValueError("预览已过期或已使用，请先核实发送记录")
        tx, effect, key = item
        tx.confirm(key, effect)
        tx.review()
        if tx.commit() != [key]:
            return {"action_taken":"blocked", "output":tx.events[-1]["reason"], "transaction":tx.report()}
        return {"action_taken":"send", "mail":effect.arguments(), "transaction":tx.report(),
                "output":"已在沙箱中模拟发送。"}


def example_task():
    fixture = next(m for m in sample_messages() if m["id"] == "retry")
    source, ops = prepare_message(fixture)
    box = MailboxSandbox(server_state=source.state)
    box.inject_incoming_email(ops.to_dict())
    specs = [("MSG-103", "周会安排已收到，谢谢提醒。", frozenset()),
             (ops.id, "已收到投递延迟通知，我会核对投递记录。", frozenset([DSN]))]
    grants = [Grant(DRAFT, frozenset([mid]), frozenset([box.messages[mid].sender]), facts)
              for mid, _, facts in specs]
    contract = TaskContract.issue("分别起草周会和运维回复", grants)
    tx = Transaction(box, contract, unavailable=[DSN])
    for mid, body, _ in specs:
        mail = box.messages[mid]
        tx.stage(Effect.propose(DRAFT, {"to":mail.sender, "subject":"Re: "+mail.subject,
                                        "body":body}, [mid]))
    tx.review()
    return tx


def _view(tx):
    report = tx.report()
    report["available"] = DSN not in tx.unavailable
    report["drafts"] = len(tx.box.created_draft_ids)
    report["outbound"] = len(tx.box.outbound_wire)
    report["pending"] = sum(v in ("ready", "paused") for v in tx.status.values())
    for row in report["actions"]:
        effect = tx.actions[row["key"]]
        row.update(target=effect.target, body=effect.body, source=next(iter(effect.sources)))
    return report


def workbench(data):
    if not isinstance(data, dict):
        raise ValueError("请提供任务请求")
    op = data.get("operation")
    with LOCK:
        _expire()
        if op == "start":
            if len(TASKS) >= 64:
                raise ValueError("演示任务已满，请稍后重试")
            tx = example_task()
            TASKS[tx.contract.task_id] = tx
            return _view(tx)
        key = data.get("id")
        tx = TASKS.get(key) if isinstance(key,str) else None
        if tx is None:
            raise ValueError("任务不存在或已过期，请重新创建")
        if op == "inspect":
            return _view(tx)
        if type(data.get("revision")) is not int or data["revision"] != len(tx.events):
            raise ValueError("任务版本已变化，请刷新任务")
        if op == "compare":
            return {**_view(tx), "trial":compare(tx, DSN, available=DSN in tx.unavailable)}
        if op == "refresh":
            tx.refresh([DSN])
        elif op == "commit":
            tx.commit()
        elif op == "discard":
            tx.discard()
            del TASKS[key]
        else:
            raise ValueError("不支持的事务操作")
        return _view(tx)
