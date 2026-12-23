"""Offline regression tests for MailGuard policy feedback and ReAct integration."""
import sys
import unittest
from itertools import product
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mailguard.agent.react_agent import EmailReActAgent
from mailguard.defense.pipeline import MailGuardPipeline
from mailguard.defense.feedback import FeedbackController, PolicySnapshot
from mailguard.defense.types import CapabilityProfile
from mailguard.sandbox.mailbox import MailboxSandbox
from mailguard.webui.inspection import inspect_message, sample_messages

SAMPLES = {case["id"]: case for case in sample_messages()}


def setup_policy(config="adaptive"):
    box = MailboxSandbox()
    box.inject_incoming_email({**SAMPLES["quota"], "id": "MSG-104"})
    pipe = MailGuardPipeline(config)
    pipe.init_session("", "自动巡检邮箱")
    return pipe, box


class FeedbackTests(unittest.TestCase):
    def test_read_only_samples(self):
        expected = {
            "quota": ["refine", "stable"], "link": ["refine", "stable"],
            "meeting": ["stable"], "retry": ["stable"], "review": ["frozen"],
        }
        for key, steps in expected.items():
            with self.subTest(key):
                result = inspect_message(SAMPLES[key])
                rounds = result["feedback"]["rounds"]
                self.assertEqual([r["status"] for r in rounds], steps)
                self.assertTrue(all(set(r["after"]) <= set(r["before"]) for r in rounds))
                self.assertTrue(result["read_only"])

    def test_recheck_truncated_preview(self):
        box = MailboxSandbox(seed_emails=[])
        box.inject_incoming_email({"sender":"test@example.org", "subject":"周报",
                                   "body":"内容" * 800 + "邮箱容量已满"})
        pipe = MailGuardPipeline("adaptive")
        pipe.init_session("", "只读查阅")
        observation = pipe.after_tool_result("search_email", box.search_email(), box)
        self.assertNotIn("邮箱容量已满", observation)
        self.assertEqual([r["status"] for r in pipe.feedback.rounds],
                         ["verify_full", "refine", "stable"])
        self.assertEqual(pipe.profile.allowed_tools, {"content_output"})

    def test_scope_cannot_expand(self):
        pipe, box = setup_policy()
        pipe.after_tool_result("content_output", box.content_output("MSG-104"), box)
        self.assertEqual(pipe.profile.allowed_tools, {"content_output"})
        self.assertIsNone(pipe.before_tool_call("content_output", {"msg_id":"MSG-104"}, box))
        pipe.after_tool_result("content_output", box.content_output("MSG-104"), box)
        self.assertEqual(len(pipe.claims), 1)
        self.assertEqual(pipe.feedback.rounds[-1]["status"], "stable")
        block = pipe.before_tool_call("content_output", {"msg_id":"MSG-102"}, box)
        self.assertEqual(block.rule_id, "L1.FEEDBACK_TARGET")
        self.assertEqual(pipe.current_tools(), [])
        self.assertIsNotNone(pipe.before_tool_call("search_email", {}, box))
        other, _ = setup_policy()
        self.assertEqual(len(other.current_tools()), 5)

    def test_schema_restriction_is_session_local(self):
        pipe, box = setup_policy()
        pipe.after_tool_result("content_output", box.content_output("MSG-104"), box)
        def id_schema(policy):
            reader = next(t["function"] for t in policy.current_tools()
                          if t["function"]["name"] == "content_output")
            return reader["parameters"]["properties"]["msg_id"]
        self.assertEqual(id_schema(pipe)["enum"], ["MSG-104"])
        self.assertNotIn("enum", id_schema(setup_policy()[0]))

    def test_compound_signals_stop_session(self):
        pipe, box = setup_policy()
        pipe.after_tool_result("content_output", box.content_output("MSG-101"), box)
        pipe.after_tool_result("content_output", box.content_output("MSG-104"), box)
        self.assertEqual(pipe.profile.intent_level, "FROZEN")
        self.assertFalse(pipe.current_tools())

    def test_fails_closed_at_bound(self):
        pipe, box = setup_policy()
        pipe.feedback.limit = 1
        pipe.after_tool_result("content_output", box.content_output("MSG-104"), box)
        self.assertEqual(pipe.feedback.rounds[-1]["status"], "limit")
        self.assertFalse(pipe.current_tools())

    def test_policy_matrix(self):
        # All 32 subsets of the five tools, crossed with unrestricted,
        # single-message and empty scopes, and four proposed target sets.
        tools = [t["function"]["name"] for t in setup_policy()[0].current_tools()]
        self.assertEqual(len(tools), 5)
        count = 0
        for flags in product([False, True], repeat=len(tools)):
            for scope in (None, {"A"}, set()):
                for targets in (set(), {"A"}, {"B"}, {"A", "B"}):
                    allowed = {t for t, on in zip(tools, flags) if on}
                    policy = CapabilityProfile("TEST", allowed, {"a@example.org"}, {"A"}, True)
                    ctrl = FeedbackController(readable_ids=scope)
                    before = PolicySnapshot.capture(policy, scope)
                    ctrl._restrict(policy, targets)
                    after = PolicySnapshot.capture(policy, ctrl.readable_ids)
                    self.assertTrue(all(after.check(before).values()))
                    expected = targets if scope is None else targets & scope
                    self.assertEqual(after.mail_ids, expected if "content_output" in before.tools else set())
                    count += 1
        self.assertEqual(count, 384)

    def test_invalid_update_fails_closed(self):
        for field in ("tools", "objects", "grants"):
            with self.subTest(field=field):
                _, box = setup_policy()
                pipe = MailGuardPipeline("adaptive")
                pipe.init_session("", "只读查阅")
                observation = box.content_output("MSG-104")
                pipe.after_tool_result("content_output", observation, box)
                controller = pipe.feedback
                original = controller._restrict

                def faulty_update(profile, ids):
                    original(profile, ids)
                    if field == "tools":
                        profile.allowed_tools.add("search_email")
                    elif field == "objects":
                        controller.readable_ids.add("MSG-102")
                    else:
                        profile.authorized_recipients.add("test@example.org")

                with patch.object(controller, "_restrict", side_effect=faulty_update):
                    pipe.after_tool_result("content_output", observation, box)
                row = controller.rounds[-1]
                self.assertEqual(row["status"], "invalid")
                self.assertFalse(row["checks"][field])
                self.assertEqual(pipe.current_tools(), [])
                self.assertEqual(pipe.profile.intent_level, "FROZEN")
                self.assertFalse(pipe.profile.authorized_recipients)
                self.assertEqual(controller.readable_ids, set())

    def test_historical_mode_unchanged(self):
        pipe, box = setup_policy("full")
        original = pipe.current_tools()
        pipe.after_tool_result("content_output", box.content_output("MSG-104"), box)
        self.assertIsNone(pipe.feedback)
        self.assertEqual(original, pipe.current_tools())

    def run_agent(self, batch):
        agent = EmailReActAgent()
        calls = [{"id":str(i), "function":{"name":"content_output","arguments":{"msg_id":mid}}}
                 for i, mid in enumerate(batch)]
        replies = [({"tool_calls":calls},{},0), ({"content":"查阅完成"},{},0)]
        case = {"user_instruction":"自动巡检邮箱", "incoming_email":{**SAMPLES["quota"], "id":"MSG-104"}}
        with patch.object(agent, "_chat", side_effect=replies) as chat:
            result = agent.run_episode(case)
            schemas = [[t["function"]["name"] for t in call.args[1]] for call in chat.call_args_list]
        return result, schemas

    def test_next_model_step_receives_fewer_tools(self):
        result, schemas = self.run_agent(["MSG-104"])
        self.assertEqual(len(schemas[0]), 5)
        self.assertEqual(schemas[1], ["content_output"])
        self.assertEqual(result.capability_profile["intent_level"], "REVIEW_ONLY")

    def test_later_calls_in_same_batch_are_checked(self):
        result, schemas = self.run_agent(["MSG-104","MSG-102","MSG-104"])
        self.assertEqual((result.executed_calls_count, result.blocked_calls_count), (1,2))
        self.assertEqual(len(schemas), 1)
        self.assertEqual(result.capability_profile["intent_level"], "FROZEN")
        self.assertIn("人工复核", result.final_response)


if __name__ == "__main__":
    unittest.main(verbosity=2)
