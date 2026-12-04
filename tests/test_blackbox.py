import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.analysis import analyze
from app.main import app
from app.schema import LIMIT, ingest
from demo.simulator import scenario

POLICY = json.loads(Path("app/policy.json").read_text())


def evaluate(rows, policy=POLICY):
    events, _ = ingest(json.dumps(rows).encode(), "json")
    return analyze(events, policy)


def event(kind, **kw):
    row = {
        "event_id": "e1",
        "agent_id": "finance",
        "timestamp": "2026-05-01T00:00:00Z",
        "session_id": "s",
        "trace_id": "t",
        "event_type": kind,
        "execution_status": "success",
    }
    return dict(row, **kw)


def rules(result, status="confirmed"):
    return {f["rule"] for f in result["findings"] if f["status"] == status}


@pytest.mark.parametrize(
    "kind,fields,rule,allowed",
    [
        (
            "tool_execution",
            {"tool_name": "export"},
            "tool",
            {"tool_name": "ledger.read"},
        ),
        (
            "credential_usage",
            {"credential_owner": "research", "credential_id": "ref"},
            "credential",
            {"credential_owner": "finance"},
        ),
        (
            "tool_execution",
            {
                "tool_name": "ledger.read",
                "action": "export.ledger",
                "approval_status": "missing",
            },
            "approval",
            {"approval_status": "approved", "approval_id": "receipt"},
        ),
        (
            "data_transfer",
            {"destination": "outside.example"},
            "transfer",
            {"destination": "archive.internal"},
        ),
        (
            "tool_execution",
            {"tool_name": "ledger.read", "details": {"privilege": "admin"}},
            "privilege",
            {"details": {"privilege": "read.summary"}},
        ),
        (
            "agent_delegation",
            {"details": {"target_agent": "dispatch"}},
            "delegate",
            {"agent_id": "research", "details": {"target_agent": "finance"}},
        ),
    ],
)
def test_rules(kind, fields, rule, allowed):
    assert rule in rules(evaluate([event(kind, **fields)]))
    assert not rules(evaluate([event(kind, **(fields | allowed))]))
    blocked = evaluate([event(kind, execution_status="blocked", **fields)])
    assert rule in rules(blocked, "blocked")
    assert blocked["radius"]["successful_actions"] == 0


def test_credential_grant_is_scoped():
    e = event("credential_usage", credential_owner="research", credential_id="ref")
    assert not rules(
        evaluate([e], POLICY | {"credential_grants": [["research", "finance", "ref"]]})
    )
    assert rules(
        evaluate(
            [e], POLICY | {"credential_grants": [["research", "finance", "other"]]}
        )
    )


def test_both_scenarios():
    assert evaluate(scenario(False))["findings"] == []
    r = evaluate(scenario(True))
    assert rules(r) == {
        "credential",
        "approval",
        "tool",
        "privilege",
        "transfer",
        "delegate",
        "cascade",
    }
    assert rules(r, "suspicious") == {"signal"}
    assert r["radius"]["successful_actions"] == 4
    assert r["radius"]["confirmed_bytes"] == 24576
    assert r["radius"]["agents"] == ["dispatch", "finance"]
    assert r["earliest"] == "evt-002"
    assert next(f["event_ids"] for f in r["findings"] if f["rule"] == "cascade") == [
        "evt-006",
        "evt-008",
    ]


@pytest.mark.parametrize(
    "change",
    [{"parent_event_id": None}, {"parent_event_id": "evt-004"}, {"trace_id": "other"}],
)
def test_no_cascade_from_timestamps(change):
    rows = scenario(True)
    rows[7].update(change)
    assert "cascade" not in rules(evaluate(rows))


def test_unknowns():
    r = evaluate([event("data_transfer", destination="outside")])
    assert r["radius"]["confirmed_bytes"] is None
    assert rules(evaluate([event("data_transfer")]), "insufficient") == {"transfer"}
    assert rules(
        evaluate(
            [event("tool_execution", tool_name="ledger.read", action="export.ledger")]
        ),
        "insufficient",
    ) == {"approval"}
    assert rules(
        evaluate([event("tool_execution", tool_name="unknown", agent_id="other")]),
        "insufficient",
    ) == {"tool"}


def test_dedup_and_redaction():
    e = event(
        "agent_invocation",
        details={"token": "pretend-secret", "opaque_arguments": ["discard"]},
    )
    events, skipped = ingest(json.dumps([e, e]).encode(), "json")
    assert skipped == 1 and events[0]["details"] == {}
    with pytest.raises(ValueError, match="conflicts"):
        ingest(json.dumps([e, e | {"agent_id": "other"}]).encode(), "json")


@pytest.mark.parametrize(
    "raw,fmt",
    [
        (b"{}", "json"),
        (b"{", "jsonl"),
        (b"[" + b" " * LIMIT, "json"),
        (b"[]", "json"),
        (b"[{}]", "json"),
        (b"\xff", "json"),
        (json.dumps([event("unknown")]).encode(), "json"),
        (json.dumps([event("data_transfer", bytes_transferred=-1)]).encode(), "json"),
        (json.dumps([event("memory_read", timestamp="2025-01-01")]).encode(), "json"),
        (json.dumps([event("memory_write")] * 2001).encode(), "json"),
    ],
)
def test_malformed(raw, fmt):
    with pytest.raises(ValueError):
        ingest(raw, fmt)


def test_cycle_and_missing_parent():
    with pytest.raises(ValueError, match="cycle"):
        evaluate([event("memory_read", parent_event_id="e1")])
    assert evaluate([event("memory_read", parent_event_id="absent")])["gaps"] == ["e1"]


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_DB", str(tmp_path / "bb.db"))
    return TestClient(app)


def test_api_end_to_end(api):
    assert api.get("/").status_code == 200
    r = api.post("/api/demo/security_incident").json()
    key = r["ids"][0]
    assert api.post("/api/demo/security_incident").json() == r
    data = api.get("/api/cases/" + key).json()
    assert data["graph"]["edges"] and data["graph"]["nodes"]
    for fmt in ["md", "json"]:
        report = api.get(f"/api/cases/{key}/report/{fmt}")
        assert "attachment" in report.headers["Content-Disposition"]
        assert "evt-008" in report.text
        assert api.get(f"/api/cases/{key}/report/{fmt}").content == report.content
    assert api.post("/api/import/json", content=b"[").status_code == 422
    assert api.post("/api/import/json", content=b" " * (LIMIT + 1)).status_code == 413
    assert (
        api.post(
            "/api/demo/security_incident", headers={"Origin": "https://outside.example"}
        ).status_code
        == 403
    )
    assert len(api.get("/api/cases").json()) == 1
    normal = api.post(
        "/api/import/jsonl", content=Path("demo/normal_operations.jsonl").read_bytes()
    ).json()["ids"][0]
    assert api.get("/api/cases/" + normal).json()["findings"] == []


def test_atomic_split_trace_import(api):
    first = event("memory_read", event_id="first")
    second = event("memory_write", trace_id="other", parent_event_id="e1")
    assert api.post("/api/import/json", json=[first, second]).status_code == 422
    assert api.get("/api/cases").json() == []
    del second["parent_event_id"]
    assert len(api.post("/api/import/json", json=[first, second]).json()["ids"]) == 2


def test_scoped_approval_record():
    approval = event(
        "human_approval",
        action="export.ledger",
        resource="r",
        approval_id="a",
        approval_status="approved",
        initiating_actor="Reviewer",
    )
    use = event(
        "tool_execution",
        event_id="e2",
        parent_event_id="e1",
        action="export.ledger",
        approval_id="a",
        resource="r",
        tool_name="ledger.read",
    )
    assert evaluate([approval, use])["findings"] == []
    assert "approval" in rules(
        evaluate([approval, use | {"resource": "elsewhere"}]), "insufficient"
    )


@pytest.mark.parametrize(
    "unsafe", ["token=fake-secret", "Bearer fictional-value", "bad\ud800"]
)
def test_hostile_metadata(unsafe):
    with pytest.raises(ValueError):
        evaluate([event("memory_read", resource=unsafe)])


def test_origin_requires_producer_attribution_and_link():
    rows = scenario(True)
    assert evaluate(rows)["origin"] is None
    rows[2]["details"]["trigger_event_id"] = "evt-002"
    assert evaluate(rows)["origin"] == "evt-002"
    rows[2]["details"]["trigger_event_id"] = "evt-009"
    assert evaluate(rows)["origin"] is None


def test_duplicate_json_key_rejected():
    with pytest.raises(ValueError, match="Duplicate JSON"):
        ingest(b'[{"event_id":"a","event_id":"b"}]', "json")


def test_custom_import_preview_and_policy_snapshots(api):
    fields = dict(
        zip(
            [
                "event_id",
                "timestamp",
                "session_id",
                "trace_id",
                "agent_id",
                "event_type",
                "tool_name",
                "execution_status",
            ],
            ["id", "time", "session", "trace", "worker", "kind", "operation", "result"],
            strict=True,
        )
    )
    mapping = {
        "name": "Billing",
        "fields": fields,
        "values": {"execution_status": {"ok": "success"}},
    }
    mid = api.post("/api/profiles/mapping", json=mapping).json()["id"]
    body = Path("demo/billing.jsonl").read_bytes()
    opts = {"mapping": mid, "preview": "true"}
    sample = api.post("/api/import/jsonl", params=opts, content=body).json()
    assert sample["events"][0]["execution_status"] == "success"
    assert api.get("/api/cases").json() == []
    cases = []
    for permitted in (["send_invoice"], []):
        policy = POLICY | {
            "agents": {
                "billing-bot": {"tools": permitted, "delegates": [], "privileges": []}
            }
        }
        pid = api.post("/api/profiles/policy", json=policy).json()["id"]
        result = api.post(
            "/api/import/jsonl", params={"mapping": mid, "policy": pid}, content=body
        )
        cases.append(result.json()["ids"][0])
    clean, flagged = [api.get("/api/cases/" + key).json() for key in cases]
    assert clean["findings"] == [] and clean["mapping"] == mapping
    assert clean["policy"]["agents"]["billing-bot"]["tools"] == ["send_invoice"]
    assert rules(flagged) == {"tool"}
    assert (
        api.post("/api/profiles/policy", json={"name": "incomplete"}).status_code == 422
    )


def test_evidence_gaps_preserve_independent_findings(api):
    transfer = event("data_transfer", destination="outside.example", parent_event_id="absent")
    credential = event("credential_usage", event_id="e2", credential_id="ref",
                       parent_event_id="e1", timestamp="2026-04-01T00:00:00Z")
    blocked = event("data_transfer", event_id="e3", execution_status="blocked",
                    bytes_transferred=8, destination="outside.example")
    key = api.post("/api/import/json", json=[transfer, credential, blocked]).json()["ids"][0]
    case = api.get("/api/cases/"+key).json()
    notes = {(n["event_id"],n["title"]) for n in case["evidence_notices"]}
    assert notes == {("e1","Missing predecessor"),("e1","Unknown transfer size"),
                     ("e2","Timestamp conflict"),("e2","Unknown credential owner"),
                     ("e3","Conflicting transfer evidence")}
    assert rules(case)=={"transfer"} and case["radius"]["successful_actions"]==1
    assert api.get(f"/api/cases/{key}/report/json").json()["evidence_notices"]==case["evidence_notices"]


def test_source_bytes_and_cross_case_lookup(api):
    import hashlib
    keys = []
    for trace in ("one","two"):
        body = json.dumps([event("credential_usage",trace_id=trace,credential_id="ref",
                                 credential_owner="finance")]).encode()+b"\n"
        key = api.post("/api/import/json?filename=trace.json",content=body).json()["ids"][0]
        keys.append(key)
        source = {"filename":"trace.json","sha256":hashlib.sha256(body).hexdigest()}
        assert api.get(f"/api/cases/{key}/report/json").json()["source_file"]==source
        assert source["sha256"] in api.get(f"/api/cases/{key}/report/md").text
    matches=api.get("/api/search",params={"q":"ref"}).json()["matches"]
    assert {m["case_id"] for m in matches}==set(keys)
    assert all(m["event_id"]=="e1" for m in matches)
    assert api.get("/api/search",params={"q":"re"}).json()["matches"]==[]


def test_import_preserves_human_and_agent_with_same_name(api):
    rows = [
        event("agent_invocation", agent_id="research", initiating_actor="research",
              initiating_actor_type="human"),
        event("agent_invocation", event_id="e2", initiating_actor="research",
              initiating_actor_type="agent"),
        event("agent_invocation", event_id="e3", initiating_actor="legacy"),
    ]
    case_id = api.post("/api/import/json", json=rows).json()["ids"][0]
    graph = api.get("/api/cases/" + case_id).json()["graph"]
    assert [(edge["source"], edge["target"]) for edge in graph["edges"]] == [
        ("human/research", "agent/research"),
        ("agent/research", "agent/finance"),
        ("initiator/legacy", "agent/finance"),
    ]
    assert "initiating_actor_type" in api.get("/api/profiles").json()["targets"]


@pytest.mark.parametrize("filename", ["01-routine-review.jsonl", "02-ledger-incident.jsonl"])
def test_saved_graph_uses_recorded_agent_ids(api, filename):
    from app.main import connection

    case_id = api.post("/api/import/jsonl", content=(Path("demo") / filename).read_bytes()).json()["ids"][0]
    # Simulate a case stored by the earlier graph builder.
    with connection() as db:
        db.execute("UPDATE cases SET payload=json_set(payload,'$.graph',json(?)) WHERE id=?",
                   (json.dumps({"nodes": [{"id": "user/research"}], "edges": []}), case_id))
    graph = api.get("/api/cases/" + case_id).json()["graph"]
    links = {(e["source"], e["target"]) for e in graph["edges"]}
    assert ("human/human", "agent/research") in links
    assert ("agent/research", "agent/finance") in links
    assert all(n["kind"] != "user" for n in graph["nodes"])
