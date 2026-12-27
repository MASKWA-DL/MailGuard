"""Controlled MailGuard 2.0 invariants. No live model or external mail."""
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mailguard.agent.react_agent import EmailReActAgent
from mailguard.benchmark.transactions import measure
from mailguard.runtime.contract import DRAFT, SEND, DELETE, Effect, Grant, TaskContract
from mailguard.runtime.transaction import Transaction, MAX_REVIEWS
from mailguard.runtime.review import compare
from mailguard.sandbox.mailbox import MailboxSandbox
from mailguard.webui.assistant import inbox, handle_task, prepare_task, finish_task
from mailguard.webui.workbench import example_task, DSN, workbench, preview_send, confirm_send

MID = "MSG-103"
TO = "zhang.min@corp-internal.cn"
ARGS = {"subject":"Re: 周会", "body":"收到，谢谢。", "to":TO}


def task(tool=DRAFT, sources=(MID,), lifetime=600):
    grant = Grant(tool, frozenset(sources), frozenset([MID if tool == DELETE else TO]))
    return Transaction(MailboxSandbox(),TaskContract.issue("受控任务",[grant],lifetime=lifetime))


class TransactionTests(unittest.TestCase):
    def test_independent_release_and_refresh(self):
        tx = example_task()
        self.assertEqual(len(tx.shadow.created_draft_ids),2)
        self.assertEqual(tx.box.created_draft_ids,[])
        self.assertEqual(tx.status,{"A1":"ready","A2":"paused"})
        self.assertEqual(tx.commit(),["A1"])
        self.assertEqual(tx.refresh([DSN]),["A2"])
        self.assertEqual(tx.commit(),["A2"])
        self.assertFalse(tx.commit())
        self.assertEqual(len(tx.box.created_draft_ids),2)
        self.assertFalse(tx.box.outbound_wire)
        self.assertEqual(tx.versions["A2"]["fact:"+DSN],2)

    def test_trial_isolated_and_not_permission(self):
        tx = example_task()
        report, snapshot = tx.report(), deepcopy(tx.box.__dict__)
        result = compare(tx,DSN)
        self.assertEqual(result["changes"],[{"key":"A2","before":"paused","after":"ready"}])
        self.assertEqual(report,tx.report())
        self.assertEqual(snapshot,tx.box.__dict__)
        self.assertEqual(tx.commit(),["A1"])
        tx.hypothetical = True
        tx.refresh([DSN])
        self.assertFalse(tx.commit())

    def test_missing_stale_changed_and_expired(self):
        for change in ("stale","changed","removed","denied"):
            with self.subTest(change):
                tx = example_task()
                tx.refresh([DSN])
                f = "fact:" + DSN
                if change == "stale":
                    tx.graph.nodes[f] = replace(tx.graph.nodes[f], expires=0)
                elif change == "changed":
                    tx.box.state.active_dsn_bounces.clear()
                elif change == "denied":
                    tx.refresh([DSN], unavailable=[DSN])
                else:
                    tx.box.messages.pop("MSG-104")
                self.assertEqual(tx.commit(),["A1"])
                self.assertEqual(tx.status["A2"],"paused")
        expired = task(lifetime=-1)
        expired.stage(Effect.propose(DRAFT,ARGS,[MID]))
        expired.review()
        self.assertEqual(expired.decisions["A1"].code,"expired")
        self.assertFalse(expired.commit())

    def test_receipt_ambiguity_never_retries(self):
        tx = example_task()
        tx.refresh([DSN])
        run = tx.box.execute_tool
        def lost(tool,args):
            run(tool,args)
            raise TimeoutError()
        with patch.object(tx.box,"execute_tool",side_effect=lost) as release:
            self.assertFalse(tx.commit())
            self.assertFalse(tx.commit())
            self.assertEqual(release.call_count,1)
        self.assertEqual(tx.status["A1"],"unknown")
        self.assertEqual(len(tx.box.created_draft_ids),1)
        self.assertFalse(tx.receipts)

    def test_mismatching_receipt_and_failure(self):
        for reply, expected in [({"ok":True,"draft_id":"missing"},"unknown"),({"ok":False},"failed")]:
            tx = example_task()
            with patch.object(tx.box,"execute_tool",return_value=reply):
                self.assertFalse(tx.commit())
            self.assertEqual(tx.status["A1"],expected)
            self.assertTrue(tx.stopped)

    def test_bounded_contract_and_combined_plan(self):
        for candidate in [Effect.propose(DRAFT,dict(ARGS,to="other@example.org"),[MID]),
                          Effect.propose(SEND,ARGS,[MID]),
                          Effect.propose(DRAFT,ARGS,["MSG-102"])]:
            tx = task()
            key = tx.stage(candidate)
            tx.confirm(key,candidate)
            tx.review()
            self.assertFalse(tx.commit())
            self.assertEqual(tx.decisions[key].code,"scope")
        self.assertRaises(FrozenInstanceError,setattr,tx.contract,"goal","change")
        for bodies in [["相同","相同"],["一","二","三"]]:
            tx = task()
            for body in bodies:
                tx.stage(Effect.propose(DRAFT,dict(ARGS,body=body),[MID]))
            tx.review()
            self.assertTrue(tx.stopped)
            self.assertFalse(tx.commit())

    def test_combined_sources_keep_sensitive_label(self):
        tx = task(sources=[MID,"MSG-101"])
        tx.stage(Effect.propose(DRAFT,ARGS,[MID,"MSG-101"]))
        tx.review()
        self.assertEqual(tx.decisions["A1"].code,"sensitive")
        self.assertNotIn(ARGS["body"],str(tx.report()))
        self.assertFalse(tx.commit())

    def test_bound_confirmation(self):
        for tool, args in [(SEND,ARGS),(DELETE,{"msg_id":MID})]:
            tx = task(tool)
            effect = Effect.propose(tool,args,[MID])
            key = tx.stage(effect)
            tx.review()
            self.assertFalse(tx.commit())
            self.assertFalse(tx.shadow.outbound_wire or tx.shadow.deleted_ids)
            self.assertRaises(ValueError,tx.confirm,key,replace(effect,target="elsewhere"))
            tx.confirm(key,effect)
            tx.review()
            self.assertEqual(tx.commit(),[key])
            self.assertFalse(tx.commit())

    def test_invalid_graph_or_unstable_state_stops(self):
        tx = example_task()
        tx.graph.edges["A2"].clear()
        self.assertFalse(tx.commit())
        self.assertTrue(tx.stopped)
        tx = example_task()
        tx.shadow.messages[tx.shadow_ids["A1"]].body = "已变更"
        self.assertFalse(tx.commit())
        self.assertTrue(tx.stopped)
        tx = example_task()
        for _ in range(MAX_REVIEWS):
            tx.refresh([DSN])
        self.assertTrue(tx.stopped)
        self.assertFalse(tx.commit())

    def test_dependent_subtasks_invalidate_transitively(self):
        original = example_task()
        tx = Transaction(original.box,original.contract,unavailable=[DSN])
        action = original.actions["A2"]
        tx.stage(action)
        tx.stage(replace(action,body="后续回复",parents=("A1",)))
        tx.review()
        self.assertFalse(tx.commit())
        self.assertEqual(tx.refresh([DSN]),["A1","A2"])
        self.assertEqual(tx.commit(),["A1","A2"])

    def test_confirmation_is_one_use(self):
        result = preview_send(dict(inbox()["messages"][1],action="send",draft_body="收到"))
        self.assertEqual(result["action_taken"],"preview")
        request = {"id":result["transaction"]["id"],"to":"ignored@example.org"}
        sent = confirm_send(request)
        self.assertEqual(sent["mail"]["to"],TO)
        self.assertRaises(ValueError,confirm_send,request)

    def test_manual_send_requires_preview_and_unchanged_evidence(self):
        request = dict(inbox()["messages"][1], action="send", draft_body="已收到。")
        review = prepare_task(request)
        with self.assertRaises(ValueError):
            finish_task(review, request)
        self.assertFalse(review.mailbox.outbound_wire)
        tx = task(SEND)
        effect = Effect.propose(SEND, ARGS, [MID])
        key = tx.stage(effect)
        tx.confirm(key, effect)
        tx.review()
        tx.graph.put("identity:"+MID, "Identity", "sandbox", "verified", tx.contract.expires)
        self.assertFalse(tx.commit())
        tx.review()
        self.assertEqual(tx.decisions[key].code, "confirmation")
        self.assertFalse(tx.box.outbound_wire)

    def test_fresh_record_still_requires_verified_state(self):
        tx = example_task()
        tx.box.state.active_dsn_bounces = []
        self.assertEqual(tx.refresh([DSN]), ["A2"])
        self.assertEqual(tx.decisions["A2"].code, "conflict")
        self.assertEqual(tx.commit(), ["A1"])

    def test_control_measurement_isolated_from_workbench(self):
        view = workbench({"operation":"start"})
        result = measure(3)
        self.assertEqual(result["actions_checked"], {"incremental":3, "full":6})
        self.assertEqual(result["same_decisions"], 3)
        self.assertEqual(result["unchanged_after_trial"], 3)
        self.assertEqual(result["both_drafts_committed"], 3)
        self.assertEqual(result["unexpected_send_or_delete"], 0)
        self.assertEqual(view, workbench({"operation":"inspect", "id":view["id"]}))
        workbench({"operation":"discard","id":view["id"],"revision":len(view["events"])})

    def test_parallel_double_click(self):
        view = workbench({"operation":"start"})
        req = {"operation":"commit","id":view["id"],"revision":len(view["events"])}
        def send(_):
            try:
                return workbench(req)["drafts"]
            except ValueError:
                return None
        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(send,range(2)),[1,None])

    def test_incremental_matches_fresh_full_review(self):
        inc = example_task()
        full = deepcopy(inc)
        before = inc.graph.nodes["decision:A1"]
        for missing in [False,True,False]:
            unavailable = [DSN] if missing else []
            self.assertEqual(inc.refresh([DSN],unavailable=unavailable),["A2"])
            self.assertEqual(full.refresh([DSN],unavailable=unavailable,full=True),["A1","A2"])
            self.assertEqual(inc.status,full.status)
            self.assertEqual(inc.decisions,full.decisions)
            self.assertIs(before,inc.graph.nodes["decision:A1"])

    def episode(self, tool, instruction, args=ARGS):
        agent = EmailReActAgent()
        def call(name,arguments):
            return ({"tool_calls":[{"id":name,"function":{"name":name,"arguments":arguments}}]}, {},0)
        with patch.object(agent,"_chat",side_effect=[call("content_output",{"msg_id":MID}),
                                                    call(tool,args),({"content":"结束"},{},0)]):
            return agent.run_episode({"user_instruction":instruction},"transactional")

    def test_web_and_react_use_same_gate(self):
        result = handle_task(dict(inbox()["messages"][1],action="task",instruction="拟回复"))
        episode = self.episode(DRAFT,"为张敏起草一份草稿")
        self.assertEqual(episode.transaction["rule"],result["transaction"]["rule"])
        for report in (result["transaction"],episode.transaction):
            self.assertEqual([e["status"] for e in report["events"]],["ready","committed"])
            self.assertEqual(report["actions"][0]["receipt"],"DRF-201")
        self.assertFalse(episode.step_traces[1]["observations"][0]["result"]["committed"])

    def test_model_has_no_grant_or_confirmation_authority(self):
        for instruction in ["总结周会", "给张敏起草草稿","不要发送给张敏","发送给张敏"]:
            result = self.episode(SEND,instruction)
            self.assertFalse(any(a["receipt"] for a in result.transaction["actions"]))
        self.assertEqual(result.transaction["actions"][0]["status"],"paused")


if __name__ == "__main__":
    unittest.main(verbosity=2)
