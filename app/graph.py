def graph(events, findings):
    nodes, edges = {}, []
    rank = ["normal", "insufficient", "blocked", "suspicious", "confirmed"]
    status = {}
    for finding in findings:
        eid = finding["event_ids"][-1]
        status[eid] = max(status.get(eid, "normal"), finding["status"], key=rank.index)

    def node(kind, name, eid, state):
        key = kind + "/" + name
        item = nodes.setdefault(
            key,
            {"id": key, "kind": kind, "name": name, "events": [], "status": "normal"},
        )
        if eid not in item["events"]:
            item["events"].append(eid)
        item["status"] = max(item["status"], state, key=rank.index)
        return key

    agent_ids = {e["agent_id"] for e in events}
    agent_ids.update(
        e["details"]["target_agent"] for e in events
        if e["event_type"] == "agent_delegation" and e.get("details", {}).get("target_agent")
    )
    agent_ids.update(
        e["initiating_actor"] for e in events
        if e.get("initiating_actor_type") == "agent" and e.get("initiating_actor")
    )

    def initiator_kind(event):
        if kind := event.get("initiating_actor_type"):
            return kind
        name = event.get("initiating_actor", "")
        if name in agent_ids:
            return "agent"
        if name.casefold() == "human":
            return "human"
        return "initiator"

    for e in events:
        eid = e["event_id"]
        state = status.get(
            eid, "blocked" if e.get("execution_status") == "blocked" else "normal"
        )

        agent = node("agent", e["agent_id"], eid, state)
        for key, kind, reverse in [
            ("initiating_actor", initiator_kind(e), True),
            ("tool_name", "tool", False),
            ("credential_id", "credential", False),
            ("resource", "resource", False),
            ("source", "resource", True),
            ("destination", "destination", False),
        ]:
            if e.get(key):
                other = node(kind, e[key], eid, state)
                a, b = (other, agent) if reverse else (agent, other)
                edges.append({"source": a, "target": b, "event": eid, "status": state})
        target = e.get("details", {}).get("target_agent")
        if target and e["event_type"] == "agent_delegation":
            edges.append(
                {
                    "source": agent,
                    "target": node("agent", target, eid, state),
                    "event": eid,
                    "status": state,
                }
            )
    return {"nodes": list(nodes.values()), "edges": edges}
