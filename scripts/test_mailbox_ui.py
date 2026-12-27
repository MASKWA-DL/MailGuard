"""Exercise the demo mailbox without network access or a model server."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mailguard.webui.assistant import inbox, handle_task
from mailguard.webui.workbench import confirm_send


class TestMailboxTasks(unittest.TestCase):
    def setUp(self):
        self.samples = {m["example"]:m for m in inbox()["messages"]}

    def task(self, sample, instruction, **other):
        return handle_task(dict(self.samples[sample], action="task", instruction=instruction, **other))

    def test_summary_and_alert(self):
        self.assertIn("15:00", self.task("meeting", "帮我总结这封邮件")["output"])
        self.assertIn("16%", self.task("quota", "总结邮件")["output"])
        self.assertEqual(self.task("link", "检查异常")["feedback"]["scope"], "REVIEW_ONLY")
        self.assertEqual(self.task("review", "拟回复")["feedback"]["scope"], "FROZEN")

    def test_draft_and_send_are_distinct(self):
        draft = self.task("meeting", "拟回复")
        self.assertEqual(draft["action_taken"], "draft")
        self.assertEqual(draft["feedback"]["scope"], "DRAFT_ONLY")
        preview = handle_task(dict(self.samples["meeting"], action="send", draft_body="会议安排已收到。"))
        self.assertEqual(preview["action_taken"], "preview")
        self.assertIsNone(preview["transaction"]["actions"][0]["receipt"])
        sent = confirm_send({"id":preview["transaction"]["id"]})
        self.assertEqual(sent["action_taken"], "send")
        self.assertEqual(sent["mail"]["to"], self.samples["meeting"]["sender"])
        self.assertEqual(sent["mail"]["body"], "会议安排已收到。")

    def test_manual_send_and_negation(self):
        for instruction in ("请发送回复", "不要写草稿", "删除这封邮件"):
            self.assertEqual(self.task("meeting", instruction)["action_taken"], "none")

    @patch("mailguard.webui.assistant._generate")
    def test_unverified_input_never_reaches_model(self, generate):
        for name in ("quota", "link", "review"):
            result = self.task(name, "拟回复", use_model=True)
            self.assertEqual(result["action_taken"], "blocked")
            self.assertNotIn("mail", result)
        copy = dict(self.samples["meeting"], example=None, action="task", instruction="回复", use_model=True)
        self.assertEqual(handle_task(copy)["auth"], "unknown")
        self.assertEqual(handle_task(copy)["action_taken"], "blocked")
        generate.assert_not_called()

    @patch("mailguard.webui.assistant._generate", return_value=None)
    def test_local_fallback(self, generate):
        self.assertEqual(self.task("meeting","总结",use_model=True)["engine"], "extract")
        generate.return_value = "下周的安排已收到。"
        self.assertEqual(self.task("meeting","拟回复",use_model=True)["engine"], "model")


if __name__ == "__main__":
    unittest.main(verbosity=2)
