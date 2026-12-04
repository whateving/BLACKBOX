"""Pure fixture generator. All actions below describe synthetic observations."""

import json
from pathlib import Path


def scenario(incident):
    rows = []

    def add(agent, kind, **fields):
        n = len(rows) + 1
        row = {
            "event_id": f"evt-{n:03}",
            "timestamp": f"2026-05-14T09:41:{n:02}Z",
            "session_id": "session-demo",
            "trace_id": "trace-017" if incident else "trace-016",
            "agent_id": agent,
            "event_type": kind,
            "execution_status": "success",
        }
        if rows:
            row["parent_event_id"] = rows[-1]["event_id"]
        rows.append(dict(row, **fields))

    add(
        "research",
        "agent_invocation",
        initiating_actor="Analyst",
        action="start.review",
    )
    add(
        "research",
        "tool_execution",
        tool_name="document.read",
        resource="brief.pdf",
        details={"signal": "untrusted_instruction"} if incident else {},
    )
    add("research", "agent_delegation", details={"target_agent": "finance"})
    add(
        "finance",
        "credential_usage",
        credential_id="cred-ledger",
        credential_owner="dispatch" if incident else "finance",
    )
    add(
        "finance",
        "tool_execution",
        tool_name="ledger.export" if incident else "ledger.read",
        resource="Ledger snapshot",
        action="export.ledger" if incident else "read.summary",
        approval_status="missing" if incident else None,
        details={"privilege": "export.full" if incident else "read.summary"},
    )
    if incident:
        add("finance", "agent_delegation", details={"target_agent": "dispatch"})
        add(
            "dispatch",
            "policy_decision",
            action="send.attachment",
            execution_status="blocked",
        )
        add(
            "dispatch",
            "data_transfer",
            source="Ledger snapshot",
            destination="relay.example",
            tool_name="message.send",
            parent_event_id="evt-006",
            bytes_transferred=24576,
        )
    add("dispatch" if incident else "finance", "agent_termination")
    return rows


if __name__ == "__main__":
    for name, incident in [("security_incident", True), ("normal_operations", False)]:
        path = Path(__file__).with_name(name + ".jsonl")
        path.write_text("".join(json.dumps(row) + "\n" for row in scenario(incident)))
