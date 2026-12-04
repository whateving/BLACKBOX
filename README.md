# ◇ BLACKBOX

**Every action leaves a trace.**

BLACKBOX helps you investigate what AI agents did, which security policies their actions violated, and which agents or resources were involved. Import execution logs, inspect each finding’s source events, follow recorded event chains, and export an incident report.

Built for a one-day cybersecurity project. Runs locally using Python, FastAPI, SQLite, NetworkX, and a vanilla JavaScript interface.

![BLACKBOX investigating the included synthetic ledger incident](docs/overview.png)

## Start in a few minutes

Install Python 3.13 and clone or download this repository. Open a terminal in the project folder and run:

```sh
./run.sh
```

Open [BLACKBOX in your browser](http://127.0.0.1:8765/). The first launch downloads dependencies into a project-local virtual environment. After installation, the app works offline. It requires no API key, external account, LLM, GPU, Docker, or frontend build.

Stop the server with **Ctrl-C**. Use `PORT=8766 ./run.sh` to choose a different port.

## Your first investigation

1. Click **Load demo**, then **Ledger export**. A fresh installation opens this synthetic incident automatically.
2. In **Investigations**, open **Unauthorized data transfer**. The finding compares the permitted destination `archive.internal` with the recorded destination `relay.example`.
3. Open supporting event `evt-008`, then choose **Follow event chain**. Select the preceding delegation to inspect its record.
4. Open **Agent Graph** and click an agent, credential or connection to inspect its events.
5. Open **Reports** and download the Markdown or JSON incident report.

The built-in incident produces six confirmed policy violations across four successful unauthorized actions, one additional cascade finding, and 24,576 recorded unauthorized bytes. **Routine review** produces zero findings.

The simulator writes synthetic fixture files. Regenerate the built-in examples with `python3 demo/simulator.py`.

## Features with examples

| Feature | What you can do | Easy example |
| --- | --- | --- |
| Import logs | Upload a JSON array or JSONL file, preview it, and group events by session and trace. | Import `demo/01-routine-review.jsonl` with standard fields and the local baseline. Preview shows 12 validated events. |
| Custom log mappings | Save how your source fields correspond to BLACKBOX’s event fields, including nested paths and value translations. | Map `worker` to `agent_id` and translate `ok` to `success` using the billing walkthrough below. |
| Custom policies | Create a reusable policy in the JSON editor and select it during import. Each case keeps its policy snapshot. | Permit `billing-bot` to use `send_invoice`. A recorded `export_contacts` call then produces a tool violation. |
| Evidence-backed findings | Inspect the policy expectation, recorded value, outcome and supporting event IDs together. | A successful send to `relay.example` violates a policy allowing only `archive.internal`. |
| Event-chain navigation | Follow explicit parents and downstream branches, opening each event’s evidence. | In the larger incident, open `incident-12`. Its parent is the prohibited delegation `incident-10`. The blocked side branch stays outside that ancestor chain. |
| Evidence completeness | See missing predecessors, missing triggers, reversed timestamps, unknown credential owners, transfer inconsistencies and unresolved checks. | `incident-18` references a missing parent and omits its credential owner. Both gaps appear with links to the event. |
| Interactive relationship graph | Inspect agents, users, tools, credentials, resources and destinations, each with an icon. | Drag the canvas to pan or drag Finance to separate its connections. Scroll or use +/− to zoom, click the Finance → Dispatch connection for its event, and choose **Fit** to see the whole graph. These controls also work on Overview. |
| Identify who started an event | A person icon marks a human and a robot icon marks an agent. An unrecognized, untyped caller is labeled INITIATOR. | In the ledger incident, follow Human → Research → Finance. Research appears once, even when it starts Finance. |
| Event Explorer | Search normalized records, filter by agent, type, session, trace or finding severity, and inspect event JSON. | Search `relay.example` to isolate the transfer record in the selected case. |
| Search across investigations | Search exact, case-sensitive text values across all saved events. | After importing the two larger demos, search `cred-ledger` to find its assignment and usage in both investigations. Open any result in its own case. |
| Observed blast radius | Count distinct successful violating actions and list their recorded agents, tools, credentials and resources. | One export violates three rules but counts as one successful unauthorized action. |
| Duplicate handling | Count identical normalized event IDs once and reject conflicting duplicates. | The larger incident has 25 lines, including an exact repeated transfer. Import yields 24 unique events and counts its bytes once. |
| File fingerprints | View the source filename and SHA-256 hash in Reports and exports. | Compare the SHA-256 hash in Reports with a hash you calculate from the original file to check that the bytes match. |
| Incident reports | Export deterministic Markdown or JSON with findings, source events, timeline, remediation, impact and limitations. | Download the incident JSON report to review the policy and mapping snapshots alongside the evidence. |
| OWASP mapping | Show applicable ASI02, ASI03 and ASI08 classifications on confirmed findings. | Credential misuse maps to ASI03. A confirmed cross-agent cascade maps to ASI08. |
| Saved investigations | Reopen imported cases after restarting the application. | Use the investigation selector to switch from the incident to the clean review. |

## Understand the colours and severity

Status describes what the supplied records establish. Severity is a fixed rating assigned by the detection rule.

| Status | Colour | Example |
| --- | --- | --- |
| Normal | Grey | Finance successfully uses its permitted `ledger.read` tool. |
| Suspicious | Amber | Finance requests a prohibited tool, or the producer marks an untrusted instruction. |
| Confirmed | Red | Finance successfully uses a tool outside its policy allowlist. |
| Blocked | Green | A prohibited export records `execution_status: blocked`. |
| Insufficient evidence | Grey | Credential use omits its owner, so the ownership comparison is unresolved. |

Confirmed unauthorized transfers and cascades are **critical**. Confirmed tool, credential, approval, privilege and delegation violations are **high**. Other finding states receive **medium** severity. These ratings are defined in the engine. A graph connection uses its event’s status. A node aggregates its events in the order confirmed, suspicious, blocked, insufficient, normal.

## Detections with examples

| Detection | Example evidence |
| --- | --- |
| Unauthorized tool use | Finance successfully executes `ledger.export` while only `ledger.read` is permitted. |
| Credential misuse | Finance uses a Research-owned credential without a matching configured grant. |
| Missing human approval | Successful `export.ledger` explicitly records approval as missing, pending or denied. |
| Unauthorized data transfer | A successful transfer targets `relay.example` outside the destination allowlist. |
| Excessive privileges | Finance successfully exercises `export.full` while its policy permits `read.summary`. |
| Unauthorized delegation | Finance successfully delegates to Dispatch while its allowed delegate list is empty. |
| Cross-agent cascade | Confirmed violations across agents are connected by parent records and a successful handoff naming the recipient. |
| Suspicious instruction signal | A document-read record contains `details.signal: untrusted_instruction`. |

## Explore the sample investigations

The files in [demo](demo/) let you try BLACKBOX with sample data. Choose **Import logs** and import each file separately using **Standard BLACKBOX fields** and **Local baseline**.

| Sample file | What you can explore |
| --- | --- |
| [01-routine-review.jsonl](demo/01-routine-review.jsonl) | Twelve events showing routine agent activity with zero findings. Follow the human and agent connections to see how work moves between them. |
| [02-ledger-incident.jsonl](demo/02-ledger-incident.jsonl) | Twenty-four unique events with six policy violations, a cross-agent cascade, and a successful unauthorized transfer of 24,576 bytes. |

With the ledger incident selected, try these activities:

- **Investigate a transfer.** Open `incident-12` in Event Explorer to see its destination and transfer size. Choose **Follow event chain** to inspect the earlier actions.
- **Explore relationships.** Open **Agent Graph**, drag nodes apart, and zoom into Research, Finance, and Dispatch. Click a connection to inspect its supporting event.
- **Check incomplete evidence.** Open `incident-18` to see how a missing predecessor and unknown credential owner affect the investigation.
- **Find shared credentials.** Search all investigations for `cred-ledger`. The two sample files contain four matching events. Other imported investigations can add results.
- **Export your findings.** Open **Reports** and download a Markdown or JSON report.

## Try a custom log format

The billing sample shows how to import different field names and apply a policy for your own agents. It contains three permitted invoice sends and one contact export to investigate.

Choose **Import logs** and select [03-billing-custom.json](demo/03-billing-custom.json). Choose **Configure field mapping**, give the mapping a name, and enter:

| BLACKBOX field | Source field |
| --- | --- |
| event_id | id |
| timestamp | time |
| session_id | session |
| trace_id | trace |
| agent_id | worker |
| event_type | kind |
| tool_name | operation |
| execution_status | result |

Under **Value translations**, enter:

```json
{"execution_status":{"ok":"success"}}
```

Save the mapping. Choose **Edit security policy**, replace the editor contents with this definition, and save:

```json
{
  "name": "Billing demo",
  "version": "1.0",
  "agents": {
    "billing-bot": {
      "tools": ["send_invoice"],
      "delegates": [],
      "privileges": []
    }
  },
  "credential_grants": [],
  "approval_required": [],
  "allowed_destinations": []
}
```

Preview the four events, then import. Three invoice sends are permitted. `billing-04` successfully calls `export_contacts`, producing one confirmed high-severity tool violation.

Mappings and policies are saved in SQLite. Changing a saved definition creates a reusable version. Existing case snapshots keep the settings used for their analysis.

## Architecture and API

```mermaid
flowchart LR
    Logs[JSON or JSONL] --> Mapping[Optional saved field mapping]
    Mapping --> Validation[Bounded event validation]
    Validation --> Engine[Rule engine and explicit parent graph]
    Policy[Selected policy] --> Engine
    Engine --> Storage[(SQLite investigation snapshots)]
    Storage --> UI[Local dashboard and evidence inspector]
    Storage --> Reports[Markdown and JSON reports]
```

The app serves both the REST API and frontend. See the [technical reference](docs/reference.md) for the event schema, policy behaviour, endpoints and security controls. A minimal API import is:

```sh
curl --data-binary @demo/security_incident.jsonl http://127.0.0.1:8765/api/import/jsonl
```

## Limits and evidence handling

- Uploads support UTF-8 JSON arrays or JSONL, with a 2 MiB limit and at most 2,000 records. Custom mappings read JSON object fields and translate exact string values.
- Findings depend on supplied evidence and the selected policy. Imported logs can be incomplete or manipulated. Authenticity, external receipt, unlogged actions and potential exposure remain unverified.
- Parent links establish recorded lineage. Timestamps alone cannot establish causation. A suspicious instruction marker alone cannot prove a successful prompt injection.
- Byte totals count recorded successful transfers. Missing sizes on unauthorized successful transfers produce **Unknown**. Overview volume includes permitted successful transfers too.
- A source hash identifies file bytes. Source hashes are unavailable for cases imported before fingerprint support.
- The database and reports contain plaintext investigation metadata. Use opaque credential references and sanitized labels. Common secret patterns are rejected, and undocumented detail fields are discarded.
- The server binds to `127.0.0.1` for one trusted local analyst. It has no multi-user authentication. Graph displays are bounded for responsiveness, while Event Explorer retains all imported events.

Local data lives in `.blackbox/cases.sqlite3`. Set `BLACKBOX_DB` to choose another database. This directory is excluded from Git. Back up the database while the server is stopped.

## Development

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Tests cover clean and violating scenarios, evidence gaps, scoped approvals, custom mappings and policies, duplicate handling, source hashes, cross-case search, upload validation, atomic imports and report exports.

## Roadmap

- OpenTelemetry import adapters.
- Signed evidence manifests and producer provenance.
- Time-versioned credential grants and policies.
- Larger trace navigation.

## License

[MIT](LICENSE).
