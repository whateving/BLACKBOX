"""Assess the available records independently of policy severity."""
from datetime import datetime


def evidence_notices(case):
    events = case["events"]
    index = {e["event_id"]: e for e in events}
    notices = []

    def note(e, title, message):
        notices.append({"event_id": e["event_id"], "title": title, "message": message})

    for e in events:
        parent_id = e.get("parent_event_id")
        if parent_id:
            parent = index.get(parent_id)
            if not parent:
                note(e, "Missing predecessor", f"Parent {parent_id} is absent from this trace. The chain stops at this gap.")
            elif datetime.fromisoformat(parent["timestamp"]) > datetime.fromisoformat(e["timestamp"]):
                note(e, "Timestamp conflict", f"Recorded parent {parent_id} has a later timestamp. Check the source clocks.")
        trigger = e.get("details", {}).get("trigger_event_id")
        if trigger and trigger not in index:
            note(e, "Missing trigger", f"Referenced trigger {trigger} is absent from this trace.")
        if e["event_type"] == "data_transfer":
            amount = e.get("bytes_transferred")
            if amount and e.get("execution_status") in ("blocked","failed"):
                note(e, "Conflicting transfer evidence", f"The operation records {e['execution_status']} and {amount} bytes transferred. Verify the outcome with the source.")
            if amount is None and e.get("execution_status")=="success":
                note(e, "Unknown transfer size", "The transfer records success but omits its byte count.")
        if e["event_type"] == "credential_usage" and not e.get("credential_owner"):
            note(e, "Unknown credential owner", "The credential misuse check needs the owner's identifier.")
    for f in case["findings"]:
        if f["status"] == "insufficient":
            event = index[f["event_ids"][-1]]
            if f["rule"] == "credential" and not event.get("credential_owner"):
                continue
            note(event, f["title"] + " unresolved", f["evidence"] + " Check the policy, event fields and recorded execution outcome.")
    return notices
