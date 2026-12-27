"""Paired, deterministic sandbox microbenchmark. No model and no benchmark file writes."""
from __future__ import annotations

from copy import deepcopy
from statistics import median
from time import perf_counter_ns

from mailguard.runtime.contract import RULESET
from mailguard.runtime.review import compare
from mailguard.webui.workbench import example_task, DSN


def measure(repeats=100):
    elapsed = {"full": [], "incremental": []}
    checked = {k:0 for k in elapsed}
    same = intact = complete = unexpected = 0
    for i in range(repeats):
        inc = example_task()
        full = deepcopy(inc)
        initial = (inc.report(),deepcopy(inc.box.__dict__))
        trial = compare(inc,DSN)
        intact += int(trial["hypothetical"] and (inc.report(),inc.box.__dict__) == initial)
        pair = [("full",full),("incremental",inc)]
        for name, tx in (pair if i % 2 else reversed(pair)):
            start = perf_counter_ns()
            reviewed = tx.refresh([DSN],full=name=="full")
            elapsed[name].append((perf_counter_ns()-start)/1000)
            checked[name] += len(reviewed)
        same += int(inc.status == full.status and inc.decisions == full.decisions)
        complete += int(len(inc.commit()) == 2 and len(inc.box.created_draft_ids)==2)
        unexpected += len(inc.box.outbound_wire) + len(inc.box.deleted_ids)
    return {"rule":RULESET,"fixture":"meeting+dsn","model":None,"unique_cases":1,
            "paired_repetitions":repeats,"same_decisions":same,"unchanged_after_trial":intact,
            "both_drafts_committed":complete,"unexpected_send_or_delete":unexpected,
            "actions_checked":checked,"median_refresh_us":{k:round(median(v),2) for k,v in elapsed.items()}}
