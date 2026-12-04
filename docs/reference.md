# Event and policy reference

See the [README](../README.md) for installation, feature examples and the demo walkthrough.

## Event schema

Use UTF-8 JSON arrays or newline-delimited JSON objects. One upload can contain 1–2,000 records, up to 2 MiB. Event IDs must be unique within a file apart from identical repeats. Metadata labels have a 256-character limit. Optional fields can be omitted or null. Timestamps require an explicit UTC offset and are normalized to UTC.

| Fields | Meaning |
| --- | --- |
| **event_id, timestamp, session_id, trace_id, agent_id, event_type** | Required event identity and scope |
| parent_event_id, initiating_actor, agent_name | Explicit predecessor, initiating actor label and display name |
| initiating_actor_type | Optional `human` or `agent` classification of `initiating_actor`. Use the exact agent ID to link to an existing agent node. With no explicit type, an exact agent ID in the trace uses the agent node. The literal label `human` identifies a person. Other untyped names appear as INITIATOR. |
| credential_id, credential_owner | Opaque credential handle and owner agent |
| tool_name, action, resource | Tool identifier, operation name and resource label |
| source, destination, bytes_transferred | Transfer endpoints and nonnegative integer byte count |
| approval_id, approval_status | Scoped receipt identifier and approved, denied, missing or pending |
| execution_status | success, blocked, failed or requested |
| details | Optional structured evidence. Retained keys are target_agent, privilege, signal and trigger_event_id. The supported signal value is untrusted_instruction. Other detail keys are discarded. |

Supported types are `agent_invocation`, `agent_delegation`, `tool_invocation`, `tool_execution`, `credential_assignment`, `credential_usage`, `human_approval`, `policy_decision`, `memory_read`, `memory_write`, `data_transfer` and `agent_termination`. Unknown top-level fields produce a validation error. The inspector displays normalized evidence. Keep original incident material in your own evidence store.

```json
[{"event_id":"sample-1","timestamp":"2026-05-14T09:42:00Z","trace_id":"trace-a","session_id":"session-a","agent_id":"research","event_type":"tool_execution","tool_name":"document.read","resource":"brief.pdf","execution_status":"success"}]
```

Full fixtures are in [demo](../demo/). The validation contract lives in [app/schema.py](../app/schema.py).

## Security policies and detections

Use the policy editor during import to save and select a policy. Edit [app/policy.json](../app/policy.json) to change the bundled baseline for future imports. Each saved investigation includes the policy used at import time. Names and destinations use exact, case-sensitive matching. A missing agent allowlist leaves the comparison unresolved. An empty allowlist explicitly grants nothing.

| Rule | Evidence required for confirmation | OWASP 2026 |
| --- | --- | --- |
| Unauthorized tool usage | Successful tool invocation or execution outside the agent's tool allowlist | ASI02 |
| Credential misuse | Successful use, differing owner and agent, and no exact configured owner/agent/credential grant | ASI03 |
| Missing human approval | Successful sensitive action explicitly records missing, pending or denied approval | — |
| Unauthorized transfer | Successful transfer to a known destination outside allowed_destinations | — |
| Privilege escalation | Successful tool execution, credential use or assignment records a privilege outside the agent ceiling | ASI03 |
| Unauthorized delegation | Successful delegation to a target outside the agent's allowed delegates | — |
| Cross-agent cascade | Confirmed violations on an explicit parent chain with a successful handoff naming the downstream actor | ASI08 |

The credential grant list contains triples such as `["finance","research","cred-summary"]`. Grants represent permissions in the evaluated policy snapshot. The engine accepts an explicitly approved action with an approval ID. An ancestor human approval can also supply authorization when its ID, agent, action, resource and destination match. Missing or conflicting records can leave the assessment unresolved. A structured document signal is always suspicious evidence alone.

Applicable classifications come from the [official OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/). BLACKBOX currently maps ASI02, ASI03 and ASI08.

## Interpreting evidence

- **Confirmed** means the supplied record describes a successful operation that violates the selected policy. **Blocked**, **suspicious** and **insufficient** findings have distinct states. Failed operations do not establish a successful violation.
- The timeline orders observations by UTC time. Parent and handoff records establish the reported cascade chain. A shared trace or an earlier timestamp alone cannot establish causation. Disconnected branches can share a trace. Missing parents are listed in the JSON report.
- Blast radius counts distinct successful violating event IDs. Multiple rules can cite one event. Identifiers list entities directly observed on those events, including the named recipient of a prohibited delegation. An empty list means no identifier was observed. Missing byte counts on successful unauthorized transfers yield **Unknown**. Overview transfer volume includes all recorded successful transfers.
- The graph shows recorded interactions, including attempts. An edge opens its event. A node uses the highest-priority recorded state among its events. The overview emphasizes agents and endpoints. The expanded view includes tools and credential handles. Large trace diagrams are bounded for responsiveness. Event Explorer retains all imported events.
- The earliest signal is an observation. A producer can explicitly identify a trigger using details.trigger_event_id. Attribution requires a matching ancestor shared by the confirmed actions. Incident origin and potential exposure remain unknown where the evidence cannot establish them. The application cannot authenticate logs, prove delivery, or detect omitted activity. Policies must reflect the intended permissions at the time of the incident.

## Local REST API

| Method | Route | Result |
| --- | --- | --- |
| POST | /api/import/json or /api/import/jsonl | Raw UTF-8 request body. Returns case IDs and duplicate count. |
| POST | /api/demo/normal_operations or /api/demo/security_incident | Import bundled fixtures |
| GET | /api/cases | Saved investigation index |
| GET | /api/cases/{id} | Normalized evidence, findings, graph, policy snapshot and blast radius |
| GET | /api/cases/{id}/report/md or /api/cases/{id}/report/json | Downloadable incident report |
| GET | /openapi.json | REST interface schema |

```sh
curl --data-binary @demo/security_incident.jsonl http://127.0.0.1:8765/api/import/jsonl
```

## Security and operation

Imported data stays local. The app bounds request bodies, validates records, uses parameterized SQLite statements, escapes imported UI text and sets a restrictive Content Security Policy. The simulator and importer never invoke the recorded tools. The server validates host headers and rejects cross-origin browser writes. It serves a single trusted local analyst and has no multi-user authentication.

Supply opaque identifiers and sanitized metadata. Arbitrary prompt bodies and tool arguments are discarded inside details. Common secret patterns are rejected in metadata. Unrecognized secrets embedded in ordinary labels can still be retained. SQLite files and exported reports contain investigation metadata in plaintext. Protect them with local filesystem permissions and disk encryption. Back up the database while the service is stopped. Removing the database deletes the local investigation history.


## Additional REST endpoints

| Method | Route | Example |
| --- | --- | --- |
| GET | /api/profiles | List saved mappings, policies and supported target fields |
| POST | /api/profiles/policy | Submit a policy JSON object |
| POST | /api/profiles/mapping | Submit a mapping JSON object |
| GET | /api/search?q=cred-ledger&offset=0 | Exact event-value search across cases, 50 results per page |

Import requests accept optional mapping and policy profile IDs, preview=true, and filename query parameters. A preview validates the full file and returns up to three normalized events without storing a case.

Case responses and both report formats include evidence completeness notices. JSON reports include the evaluated policy and custom mapping. New imports include source_file.filename and source_file.sha256. Filename can be null for API clients that omit it. Older cases have no original source fingerprint. Hashes identify uploaded byte content and do not authenticate its producer.
