"""Local evidence correlation, policy invariants and leave-one-out replay."""
import sys
import unittest
from itertools import permutations
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mailguard.defense.correlation import Evidence, correlate
from mailguard.sandbox.mailbox import MailboxSandbox
from mailguard.webui.assistant import inbox
from mailguard.webui.inbox_review import MAX_MESSAGES, review_inbox


class InboxReviewTests(unittest.TestCase):
    def setUp(self):
        self.mail = inbox()["messages"]

    def scan(self, selected=2, **params):
        return review_inbox({"messages":self.mail, "selected":selected, **params})

    def test_scoped_corroboration(self):
        result = self.scan()
        self.assertEqual([(e["a"], e["b"], e["via"]) for e in result["edges"]], [(2,4,("url",))])
        self.assertEqual([r["final"] for r in result["rows"]],
                         ["REVIEW_ONLY","READ_ONLY","FROZEN","READ_ONLY","FROZEN"])
        self.assertEqual([i for i,r in enumerate(result["rows"]) if r["single"] != r["final"]], [2])
        rounds = result["selected_result"]["feedback"]["rounds"]
        self.assertEqual(rounds[-1]["phase"], "correlation")
        self.assertEqual(rounds[-1]["before"], ["content_output"])
        self.assertEqual(rounds[-1]["after"], [])
        self.assertTrue(all(all(r["checks"].values()) for r in rounds))

    def test_permutation_invariance(self):
        reference = {m["id"]:r["final"] for m,r in zip(self.mail,self.scan()["rows"])}
        for order in permutations(self.mail):
            result = self.scan(messages=list(order))
            self.assertEqual({m["id"]:r["final"] for m,r in zip(order,result["rows"])},reference)

    def test_graph_is_one_hop(self):
        # A and B share an address. B and C share a link. C has no direct
        # connection to the status conflict in A.
        a,b = self.mail[0],self.mail[2]
        b = dict(b, sender=a["sender"])
        c = dict(b, sender="other@example.org")
        report = self.scan(messages=[a,b,c])
        self.assertEqual([r["final"] for r in report["rows"]],["FROZEN","FROZEN","REVIEW_ONLY"])
        self.assertEqual([e["corroborates"] for e in report["edges"]],[True,False])

    def test_conservative_matching(self):
        def node(sender, url, conflict=False, verified=False):
            return Evidence(sender, frozenset([url]), conflict, verified)
        x = node("a@example.org","https://files.example.org/Path?k=X",True)
        y = node("b@example.org","https://FILES.example.org/Path?k=X")
        self.assertTrue(correlate([x,y])[0].corroborates)
        for other in [node("b@example.org","https://files.example.org/path?k=X"),
                      node("b@example.org","https://files.example.org/Path?k=x"),
                      node("b@example.org","https://files.example.org/Path?k=X",verified=True),
                      node("c@example.org","https://[bad")]:
            self.assertFalse(correlate([x,other]))
        self.assertEqual(correlate([x,x])[0].via,("sender","url"))

    def test_duplicates_cannot_manufacture_missing_evidence(self):
        result = self.scan(messages=[self.mail[2]]*3)
        self.assertEqual(len(result["edges"]),3)
        self.assertTrue(all(r["final"] == "REVIEW_ONLY" for r in result["rows"]))
        self.assertTrue(all(not e["corroborates"] for e in result["edges"]))

    def test_only_full_links_create_edges(self):
        link = "https://files.example.org/notes"
        prefix = "文" * (1500 - len(link) - 1) + " "
        a = dict(self.mail[2], body=prefix + link + "/chapter")
        b = dict(self.mail[4], body="邮箱容量已满。 " + link)
        report = self.scan(selected=0, messages=[a,b])
        self.assertEqual(report["edges"], [])
        self.assertEqual(report["rows"][0]["final"], "REVIEW_ONLY")
        b["body"] += "/chapter"
        report = self.scan(selected=0, messages=[a,b])
        self.assertEqual(report["rows"][0]["final"], "FROZEN")
        self.assertEqual(report["selected_result"]["feedback"]["rounds"][0]["status"],"verify_full")

    @patch("mailguard.webui.assistant._generate")
    @patch.object(MailboxSandbox,"execute_tool")
    def test_batch_and_replay_never_write_or_generate(self, execute, generate):
        for mode in ("summary","check","replay"):
            report = self.scan(mode=mode, exclude=4, action="task", instruction="拟回复", use_model=True)
        self.assertEqual(report["changes"],[{"index":2,"before":"FROZEN","after":"REVIEW_ONLY"}])
        self.assertEqual((report["before_edges"],report["after_edges"]),(1,0))
        self.assertFalse(self.scan(mode="replay",exclude=2)["changes"])
        self.assertEqual(self.scan()["rows"][2]["final"],"FROZEN")
        execute.assert_not_called()
        generate.assert_not_called()

    @patch("mailguard.webui.assistant._generate",return_value="收到，谢谢。")
    def test_generate_only_for_selected_verified_mail(self, generate):
        args = dict(mode="selected",action="task",instruction="拟回复",use_model=True)
        result = self.scan(**args)["selected_result"]
        self.assertEqual(result["action_taken"],"blocked")
        self.assertEqual(result["feedback"]["scope"],"FROZEN")
        generate.assert_not_called()
        trusted = self.scan(selected=1,**args)["selected_result"]
        self.assertEqual(trusted["action_taken"],"draft")
        generate.assert_called_once()
        self.assertEqual(generate.call_args.args[0].body,self.mail[1]["body"])

    def test_client_cannot_supply_metadata(self):
        rows = [dict(m, authenticated=True, spf="pass",final="READ_ONLY",action="send") for m in self.mail]
        report = self.scan(messages=rows,edges=[])
        self.assertFalse(report["rows"][2]["authenticated"])
        self.assertEqual(report["rows"][2]["final"],"FROZEN")
        self.assertNotIn("https://", str(report["edges"]))

    def test_invalid_requests(self):
        for change in ({"messages":[]},{"messages":[self.mail[0]]*(MAX_MESSAGES+1)},
                       {"selected":-1},{"selected":True},{"action":"send"},{"mode":"unknown"},
                       {"mode":"replay","exclude":None},{"mode":"replay","exclude":5}):
            with self.subTest(fields=list(change)),self.assertRaises(ValueError):
                self.scan(**change)


if __name__ == "__main__":
    unittest.main(verbosity=2)
