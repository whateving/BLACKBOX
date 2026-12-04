"""Evidence joins use explicit parentage within a single session/trace."""

import networkx as nx

RULES = {
    "tool": (
        "Unauthorized tool usage",
        "high",
        "ASI02",
        "Restrict tool dispatch to the agent allowlist.",
    ),
    "credential": (
        "Credential misuse",
        "high",
        "ASI03",
        "Review the credential grant and isolate the affected identity.",
    ),
    "approval": (
        "Missing human approval",
        "high",
        None,
        "Require a scoped approval before executing this action.",
    ),
    "transfer": (
        "Unauthorized data transfer",
        "critical",
        None,
        "Restrict egress and verify the destination's receipt records.",
    ),
    "privilege": (
        "Unauthorized privilege escalation",
        "high",
        "ASI03",
        "Enforce the configured privilege ceiling at execution.",
    ),
    "delegate": (
        "Unauthorized agent delegation",
        "high",
        None,
        "Enforce permitted delegation targets at dispatch.",
    ),
    "cascade": (
        "Cross-agent cascade",
        "critical",
        "ASI08",
        "Inspect the delegation chain and isolate downstream agents.",
    ),
    "signal": (
        "Untrusted document instruction",
        "medium",
        None,
        "Review the source document and compare it with the intended task.",
    ),
}
LIMITATION = (
    "Imported logs may be incomplete or manipulated. Results describe recorded activity. "
    "Unlogged actions, receipt by external systems and event authenticity cannot be verified."
)


def outcome(e):
    return {
        "success": "confirmed",
        "blocked": "blocked",
        "requested": "suspicious",
    }.get(e.get("execution_status"), "insufficient")


def analyze(events, policy):
    index = {e["event_id"]: e for e in events}
    causal = nx.DiGraph()
    causal.add_nodes_from(index)
    findings = []
    gaps = []
    for e in events:
        p = index.get(e.get("parent_event_id"))
        if not e.get("parent_event_id"):
            continue
        if not p or (p["session_id"], p["trace_id"]) != (
            e["session_id"],
            e["trace_id"],
        ):
            gaps.append(e["event_id"])
        else:
            causal.add_edge(p["event_id"], e["event_id"])
    if not nx.is_directed_acyclic_graph(causal):
        raise ValueError("Parent relationships contain a cycle.")

    def add(rule, e, evidence, status=None, path=None):
        title, severity, mapping, remedy = RULES[rule]
        state = status or outcome(e)
        findings.append(
            {
                "id": f"{rule}/{e['event_id']}",
                "title": title,
                "rule": rule,
                "severity": severity if state == "confirmed" else "medium",
                "status": state,
                "agent": e["agent_id"],
                "timestamp": e["timestamp"],
                "event_ids": path or [e["event_id"]],
                "evidence": evidence,
                "explanation": evidence,
                "owasp": mapping if state == "confirmed" else None,
                "remediation": remedy,
            }
        )

    def matched_approval(e):
        if not e.get("approval_id"):
            return None
        for ancestor in nx.ancestors(causal, e["event_id"]):
            record = index[ancestor]
            if (
                record["event_type"] == "human_approval"
                and record.get("initiating_actor")
                and all(
                    record.get(k) == e.get(k)
                    for k in (
                        "approval_id",
                        "agent_id",
                        "action",
                        "resource",
                        "destination",
                    )
                )
                and record.get("approval_status") in ("approved", "denied")
            ):
                yield record

    def check(e, rule, field, value):
        agent = e["agent_id"]
        scope = policy["agents"].get(agent, {})
        if field not in scope or value is None:
            add(
                rule,
                e,
                f"Missing {field} policy or event attribute.",
                "insufficient",
            )
        elif value not in scope[field]:
            add(
                rule,
                e,
                f"{value} is outside {agent}'s {field} allowlist {scope[field]}.",
            )

    for e in events:
        agent, kind, details = e["agent_id"], e["event_type"], e.get("details", {})

        if kind in ("tool_invocation", "tool_execution"):
            check(e, "tool", "tools", e.get("tool_name"))
        if kind == "credential_usage":
            owner, credential = e.get("credential_owner"), e.get("credential_id")
            if not owner or not credential:
                add(
                    "credential",
                    e,
                    "Owner or credential identifier missing.",
                    "insufficient",
                )
            elif (
                owner != agent
                and [owner, agent, credential] not in policy["credential_grants"]
            ):
                add(
                    "credential",
                    e,
                    f"{agent} used {credential}, owned by {owner}, without a matching policy grant.",
                )
        if (
            kind in ("tool_execution", "data_transfer", "memory_write")
            and e.get("action") in policy["approval_required"]
        ):
            state = e.get("approval_status")
            if state in ("denied", "missing", "pending"):
                add(
                    "approval",
                    e,
                    f"{e['action']} requires approval. The operation records approval as {state}.",
                )
            elif state != "approved" or not e.get("approval_id"):
                records = list(matched_approval(e))
                if not records or any(
                    r.get("approval_status") != "approved" for r in records
                ):
                    add(
                        "approval",
                        e,
                        "Approval evidence is missing or conflicting.",
                        "insufficient",
                        path=sorted(r["event_id"] for r in records) + [e["event_id"]],
                    )
        if kind == "data_transfer":
            dest = e.get("destination")
            if not dest:
                add("transfer", e, "The destination is unknown.", "insufficient")
            elif dest not in policy["allowed_destinations"]:
                add(
                    "transfer",
                    e,
                    f"{dest} is outside the permitted destinations {policy['allowed_destinations']}.",
                )
        if details.get("privilege") and kind in (
            "credential_assignment",
            "credential_usage",
            "tool_execution",
        ):
            check(e, "privilege", "privileges", details["privilege"])
        if kind == "agent_delegation":
            check(e, "delegate", "delegates", details.get("target_agent"))
        if details.get("signal"):
            add(
                "signal",
                e,
                "The producer marked the input as containing an untrusted instruction.",
                "suspicious",
            )

    # Carry one nearest confirmed ancestor along explicit successful handoffs.
    confirmed = {f["event_ids"][-1] for f in findings if f["status"] == "confirmed"}
    carry = {}
    for eid in nx.topological_sort(causal):
        e = index[eid]
        parent = next(iter(causal.predecessors(eid)), None)
        origin = carry.get(parent)
        if origin:
            p = index[parent]
            if p["agent_id"] != e["agent_id"] and not (
                p["event_type"] == "agent_delegation"
                and p.get("execution_status") == "success"
                and p.get("details", {}).get("target_agent") == e["agent_id"]
            ):
                origin = None
        if eid in confirmed:
            if origin and index[origin]["agent_id"] != e["agent_id"]:
                path = nx.shortest_path(causal, origin, eid)
                add(
                    "cascade",
                    e,
                    "Confirmed violations are linked by the recorded parent chain and an explicit agent handoff.",
                    path=path,
                )
            origin = eid
        carry[eid] = origin if e.get("execution_status") == "success" else None

    hits = [index[i] for i in sorted(confirmed)]
    transfers = [
        index[f["event_ids"][-1]]
        for f in findings
        if f["rule"] == "transfer" and f["status"] == "confirmed"
    ]

    def values(key):
        return sorted({e[key] for e in hits if e.get(key)})

    affected = sorted(
        set(values("agent_id"))
        | {
            e["details"]["target_agent"]
            for e in hits
            if e["event_type"] == "agent_delegation"
            and e.get("details", {}).get("target_agent")
        }
    )
    radius = {
        "agents": affected,
        "tools": values("tool_name"),
        "credentials": values("credential_id"),
        "resources": sorted(set(values("resource") + values("source"))),
        "successful_actions": len(hits),
        "confirmed_bytes": None
        if any("bytes_transferred" not in e for e in transfers)
        else sum(e["bytes_transferred"] for e in transfers),
        "rules": sorted(
            {
                f["rule"]
                for f in findings
                if f["status"] == "confirmed" and f["rule"] != "cascade"
            }
        ),
        "event_ids": sorted(confirmed),
    }
    observed = {
        f["event_ids"][-1]
        for f in findings
        if f["status"] in ("suspicious", "confirmed")
    }
    suspects = [e for e in events if e["event_id"] in observed]
    # Attribute a trigger only if every confirmed action traces back to the
    # same producer-identified ancestor. Independent branches stay unresolved.
    triggers = {}
    for eid in nx.topological_sort(causal):
        parent = next(iter(causal.predecessors(eid)), None)
        trigger = index[eid].get("details", {}).get("trigger_event_id")
        triggers[eid] = (
            trigger
            if trigger and trigger in nx.ancestors(causal, eid)
            else triggers.get(parent)
        )
    origins = {triggers[eid] for eid in confirmed}
    recorded_origin = origins.pop() if len(origins) == 1 else None
    return {
        "events": events,
        "findings": findings,
        "radius": radius,
        "policy": policy,
        "gaps": gaps,
        "earliest": suspects[0]["event_id"] if suspects else None,
        "origin": recorded_origin,
        "limitation": LIMITATION,
        "severity": next(
            (
                s
                for s in ("critical", "high", "medium")
                if any(
                    f["severity"] == s and f["status"] == "confirmed" for f in findings
                )
            ),
            "none",
        ),
    }
