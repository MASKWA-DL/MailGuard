"""Counterfactual review never changes an active task or releases its effects."""
from copy import deepcopy


def compare(tx, name, *, available=True, state=None):
    trial = deepcopy(tx)
    trial.hypothetical = True
    trial.confirmations.clear()
    if state is not None:
        trial.box.state = deepcopy(state)
    trial.refresh([name], unavailable=[] if available else [name], full=True)
    return {"hypothetical":True, "fact":name, "available":available, "rule":trial.report()["rule"],
            "version":trial.graph.nodes["fact:" + name].version,
            "changes":[{"key":k,"before":tx.status[k],"after":trial.status[k]}
                       for k in tx.actions if tx.status[k] != trial.status[k]],
            "checked":trial.last_checked}
