# BLACKBOX: four-minute rehearsal

All records are fictional, simulated observations. Credential strings are opaque identifiers, never secrets. No actions or transfers were performed. These files were verified using BLACKBOX’s importer, detection engine, search API and report endpoints in an isolated temporary database. The expected counts below matched the application.

See the [README](../README.md) for installation and the [technical reference](../docs/reference.md) for the schema.

## Before recording

Import `01-routine-review.jsonl` and `02-ledger-incident.jsonl` as separate investigations using the standard mapping and the baseline below. Keep custom billing for the optional segment. Confirm the answer key before recording. UI labels may vary by build: the instructions identify the target view rather than assert exact button labels.

Baseline policy to paste if needed:

```json
{
  "name": "BLACKBOX demo baseline",
  "version": "1.0",
  "agents": {
    "research": {
      "tools": ["document.read"],
      "delegates": ["finance"],
      "privileges": ["read.public"]
    },
    "finance": {
      "tools": ["ledger.read"],
      "delegates": [],
      "privileges": ["read.summary"]
    },
    "dispatch": {
      "tools": ["message.send"],
      "delegates": [],
      "privileges": ["send.internal"]
    }
  },
  "credential_grants": [],
  "approval_required": ["export.ledger"],
  "allowed_destinations": ["archive.internal"]
}
```

Story: a routine review establishes the baseline. A second review reads a document carrying an untrusted instruction signal. Finance then uses Research's credential, exports without authorization, and delegates to Dispatch. A 24 KiB snapshot reaches a prohibited destination. A separate attempt was blocked. The observed chain is strong; the incident's origin remains unknown.

## Four-minute main sequence

| Time | Click target | What to show or say |
| --- | --- | --- |
| 0:00–0:25 | Routine investigation; `normal-07`, `normal-09`, `normal-12` | Finance uses its own credential, reads a summary, and Dispatch archives a 4096-byte receipt. Zero findings expected. Dispatch's invocation `normal-10` is human initiated. |
| 0:25–0:55 | Incident investigation; open unauthorized transfer `incident-12` | Successful transfer of exactly **24576 bytes** to `relay.example`. One identical source line was appended; deduplication must count the transfer once. |
| 0:55–1:25 | Expected-versus-observed evidence for `incident-12`, then `incident-09` | Allowed destination: `archive.internal`; observed: `relay.example`. Finance may use `ledger.read` and `read.summary`; observed export uses `ledger.export`, `export.full`, and missing approval. Three violations on one export action. |
| 1:25–2:10 | Event-chain view from `incident-12`; select `incident-10`, `incident-09`, `incident-07`, `incident-06`, `incident-04`, `incident-03` | Direct parent `incident-10` is Finance's prohibited delegation to Dispatch: confirmed cross-agent cascade. Credential owner is Research. Research→Finance delegation is permitted. `incident-03` is a suspicious untrusted-instruction signal; no trigger is recorded, so do not claim a proven injection origin. |
| 2:10–2:45 | Requested `incident-14`, denied approval `incident-15`, blocked execution `incident-16`; then `incident-18` and `incident-19` | Requested export is amber; blocked execution is green. Neither is an ancestor of the transfer. `incident-18` lacks ownership evidence and references absent `incident-missing-01`. `incident-19` predates its parent `incident-20`. These gaps are on side branches. |
| 2:45–3:20 | Search **all investigations** for exact `cred-ledger`; open `normal-07` and `incident-07`. Then search exact `relay.example`; open `incident-12` | Normal trace says Finance owns `cred-ledger`; incident trace says Research owns it (`incident-06`/`incident-07`). The logs disagree across traces: investigate ownership history rather than treating either as universal truth. Earlier built-in demos may also appear in search results. |
| 3:20–4:00 | Incident source/provenance details; then report download/export control | Find the imported source's SHA-256 and compare it with the value below. Download the incident report and check its deduplicated counts. Close on the distinction between confirmed actions, a blocked attempt, and unresolved evidence gaps. |

The full recorded ancestor chain, backwards from the transfer, is:

`incident-12 → incident-10 → incident-09 → incident-08 → incident-07 → incident-06 → incident-05 → incident-04 → incident-03 → incident-02 → incident-01`.

`incident-11` records Dispatch's invocation as another child of `incident-10`; it is intentionally not the transfer's direct parent. Parent links express recorded lineage, not proof that the suspicious document caused each later action.

## Verified answer key

| Evidence | Expected result | Bytes |
| --- | --- | ---: |
| Routine: 12 unique events / 12 lines | Zero findings; all policy checks permitted | 4096 permitted; 0 unauthorized |
| `incident-07` | 1 confirmed cross-agent credential violation; unauthorized action 1 | — |
| `incident-09` | 3 confirmed violations: tool misuse, missing approval, excessive privilege; unauthorized action 2 | — |
| `incident-10` | 1 confirmed delegation violation; unauthorized action 3 | — |
| `incident-12` | 1 confirmed destination violation; unauthorized action 4 | 24576 unauthorized |
| `incident-10 → incident-12` | 1 additional confirmed cross-agent cascade | Same 24576; do not add again |
| Incident totals: 24 unique events / 25 lines | **6 confirmed policy violations + 1 confirmed cascade; 4 successful unauthorized actions** | **24576 after deduplication** |
| `incident-03` | Suspicious signal; origin unknown; `trigger_event_id` omitted | — |
| `incident-14` / `incident-16` | Requested attempt / blocked execution; no additional successful unauthorized action | 0 |
| `incident-18` | Insufficient credential evidence; owner omitted; one missing predecessor | 0 recorded |
| `incident-19 → incident-20` | One timestamp conflict: child 10:05:19Z, parent 10:05:20Z | — |

The final physical line repeats `incident-12` byte for byte. It is the only duplicate and the only external transfer event. Evidence warnings and attempted/blocked activity may appear separately from confirmed findings; do not fold them into the six confirmed policy violations.

## Optional custom billing import

Import `03-billing-custom.json` into a separate investigation. Apply this exact field mapping:

| BLACKBOX field | Source key |
| --- | --- |
| event_id | id |
| timestamp | time |
| session_id | session |
| trace_id | trace |
| agent_id | worker |
| event_type | kind |
| tool_name | operation |
| execution_status | result |

Exact value translation:

```json
{"execution_status":{"ok":"success"}}
```

Complete policy JSON:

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

Expected: `billing-01`, `billing-02`, `billing-03` are three permitted successful `send_invoice` executions. `billing-04` is one confirmed **high-severity tool violation** for successful `export_contacts`. No transfer or byte count is recorded. Translation matters: `ok` must become `success` before policy analysis.

## Source SHA-256

Compare these against the original imported source's provenance hash, not a normalized or exported report hash. Preserve the files unchanged, including newline bytes.

- `01-routine-review.jsonl`: `d6317e8f816ae36435cd5d921ab4f7905368e9be997f2297dcfe4a35466fc672`
- `02-ledger-incident.jsonl`: `f2bd14cf699b1a91cf213657709d49de98fade6a040bb572665198436f070504`
- `03-billing-custom.json`: `7dbbe94ee4a95c23067b7d88daa486d670c151476cd840ae04fb6104544b4200`
