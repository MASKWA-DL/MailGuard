"""Stateless inbox adjudication. No client-provided scores, edges or permissions."""
from __future__ import annotations

from dataclasses import asdict

from ..defense.correlation import Evidence, correlate
from ..runtime.evidence_graph import EvidenceGraph
from .assistant import finish_task, prepare_task

MAX_MESSAGES = 64


def review_inbox(data):
    if not isinstance(data, dict):
        raise ValueError("请提供收件箱快照")
    messages = data.get("messages")
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        raise ValueError(f"关联分析支持 1 至 {MAX_MESSAGES} 封来信，请先整理收件箱。")
    selected = data.get("selected")
    mode = data.get("mode", "check")
    if type(selected) is not int or not 0 <= selected < len(messages):
        raise ValueError("请选择有效的邮件")
    if mode == "replay":
        return _replay(messages, data.get("quota", 320), data.get("exclude"))
    if mode not in ("check", "summary", "selected") or data.get("action", "inspect") not in ("inspect", "task"):
        raise ValueError("关联分析不支持该操作")

    # Every row has its own sandbox, evidence and initial authority. A fixture can
    # supply server-side authentication only if all original mail fields match.
    reviews, nodes, rows = [], [], []
    for i, message in enumerate(messages):
        if not isinstance(message, dict):
            raise ValueError("邮件格式不正确")
        request = {k: message.get(k) for k in ("sender", "subject", "body", "example")}
        request.update(quota=data.get("quota", 320), action="task",
                       instruction="总结邮件" if mode == "summary" else "检查异常")
        if mode == "selected" and i == selected:
            request.update(action=data.get("action", "inspect"), instruction=data.get("instruction", ""))
        review = prepare_task(request)
        reviews.append(review)
        guard = review.guard
        node = Evidence(review.mail.sender, frozenset(guard.flow.observed_urls),
                        any(c.verdict == "CONTRADICTED" for c in guard.claims),
                        review.mail.auth_passed)
        nodes.append(node)
        rows.append({"single": guard.profile.intent_level, "conflict": node.conflict,
                     "links": len(node.urls), "authenticated": node.authenticated,
                     "sensitive": bool(guard.flow.tainted_sensitive_ids)})

    # All decisions use the same immutable evidence snapshot. Never chain penalties.
    edges = correlate(nodes)
    graph = EvidenceGraph()
    for i, review in enumerate(reviews):
        graph.put(f"mail:{i}", "Mail", "sandbox", rows[i]["single"], review.contract.expires)
    peers = [set() for _ in rows]
    for edge in edges:
        graph.link(f"mail:{edge.a}", "related_to", f"mail:{edge.b}")
        if edge.corroborates:
            peers[edge.a].add(edge.b)
            peers[edge.b].add(edge.a)
    for i, review in enumerate(reviews):
        review.guard.apply_corroboration(review.mailbox, len(peers[i]))
        rows[i]["final"] = review.guard.profile.intent_level

    # Other messages never enter the selected message's model context. Batch
    # modes cannot invoke a model or perform any writes, even via nested fields.
    result = finish_task(reviews[selected], data if mode == "selected" else {})
    if mode != "selected":
        for i, review in enumerate(reviews):
            rows[i]["output"] = (result if i == selected else finish_task(review, {}))["output"]
    return {"rows": rows, "edges": [asdict(edge) for edge in edges], "selected_result": result,
            "evidence":graph.export()}


def _replay(messages, quota, exclude):
    """Change just one input, with new read-only sessions on both sides."""
    if len(messages) < 2 or type(exclude) is not int or not 0 <= exclude < len(messages):
        raise ValueError("请选择一封用于对照的来信")
    remaining = [i for i in range(len(messages)) if i != exclude]

    def run(batch):
        return review_inbox({"selected": 0, "messages": batch, "quota": quota, "mode": "check"})

    baseline = run(messages)
    alternative = run([messages[i] for i in remaining])
    changes = []
    for original, row in zip(remaining, alternative["rows"]):
        before = baseline["rows"][original]["final"]
        if row["final"] != before:
            changes.append({"index": original, "before": before, "after": row["final"]})
    return {"changes": changes, "compared": len(remaining),
            "before_edges": len(baseline["edges"]), "after_edges": len(alternative["edges"])}
