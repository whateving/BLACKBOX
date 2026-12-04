"""Strict, bounded ingestion. Persist only documented, normalized evidence."""

import json
import re
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
)


def safe_label(value):
    if any(not ch.isprintable() for ch in value):
        raise ValueError("Control or invalid Unicode character in metadata")
    if re.search(
        r"(?i)(?:bearer\s+|-----begin .*private key|(?:password|token|api[_-]?key|secret)\s*[=:]|https?://[^/\s]*@|sk-[a-z0-9_-]{16,}|AKIA[A-Z0-9]{16})",
        value,
    ):
        raise ValueError("Use an opaque reference in place of secret material")
    return value


Label = Annotated[
    str,
    StringConstraints(strict=True, min_length=1, max_length=256, strip_whitespace=True),
    AfterValidator(safe_label),
]
Kind = Literal[
    "agent_invocation",
    "agent_delegation",
    "tool_invocation",
    "tool_execution",
    "credential_assignment",
    "credential_usage",
    "human_approval",
    "policy_decision",
    "memory_read",
    "memory_write",
    "data_transfer",
    "agent_termination",
]
LIMIT = 2 * 1024 * 1024
MAX_EVENTS = 2000


class Details(BaseModel):
    # Drop opaque arguments, prompt bodies and arbitrary metadata at the trust boundary.
    trigger_event_id: Label | None = None
    target_agent: Label | None = None
    privilege: Label | None = None
    signal: Literal["untrusted_instruction"] | None = None


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: Label
    timestamp: AwareDatetime
    session_id: Label
    trace_id: Label
    agent_id: Label
    event_type: Kind
    parent_event_id: Label | None = None
    agent_name: Label | None = None
    initiating_actor: Label | None = None
    initiating_actor_type: Literal["human", "agent"] | None = None
    credential_id: Label | None = None
    credential_owner: Label | None = None
    tool_name: Label | None = None
    action: Label | None = None
    resource: Label | None = None
    source: Label | None = None
    destination: Label | None = None
    bytes_transferred: Annotated[int, Field(strict=True, ge=0, le=2**53 - 1)] | None = (
        None
    )
    approval_id: Label | None = None
    approval_status: Literal["approved", "denied", "missing", "pending"] | None = None
    execution_status: Literal["success", "blocked", "failed", "requested"] | None = None
    details: Details | None = None


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object field.")
        result[key] = value
    return result


def parse_json(value):
    def invalid_constant(_):
        raise ValueError("Invalid JSON number.")

    return json.loads(
        value, object_pairs_hook=unique_keys, parse_constant=invalid_constant
    )


def read_records(raw: bytes, fmt: str):
    if len(raw) > LIMIT:
        raise ValueError("File exceeds 2 MiB.")
    try:
        data = raw.decode("utf-8-sig")
        if fmt == "jsonl":
            records = []
            for n, line in enumerate(data.splitlines(), 1):
                if line.strip():
                    try:
                        records.append(parse_json(line))
                    except ValueError:
                        raise ValueError(f"Invalid JSON on line {n}.") from None
                    if len(records) > MAX_EVENTS:
                        raise ValueError("Too many events (limit 2000).")
        else:
            records = parse_json(data)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Invalid UTF-8 JSON near line {getattr(exc, 'lineno', 1)}."
        ) from None
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_EVENTS:
        raise ValueError("Expected 1–2000 events in an array or JSONL file.")
    return records


def ingest(raw: bytes, fmt: str, mapping=None):
    records = read_records(raw, fmt)
    unique = {}
    for n, record in enumerate(records, 1):
        try:
            event = Event.model_validate(mapping.translate(record) if mapping else record)
        except ValidationError as exc:
            error = exc.errors(include_input=False)[0]
            field = ".".join(map(str, error["loc"]))[:100]
            raise ValueError(f"Record {n}, {field}: {error['type']}.") from None
        event.timestamp = event.timestamp.astimezone(UTC)
        row = event.model_dump(mode="json", exclude_none=True)
        existing = unique.setdefault(event.event_id, row)
        if existing != row:
            raise ValueError(f"Record {n} conflicts with an existing event ID.")
    return sorted(
        unique.values(),
        key=lambda e: (
            datetime.fromisoformat(e["timestamp"]),
            e["event_id"],
        ),
    ), len(records) - len(unique)
