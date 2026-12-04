import hashlib
import json
import os
import sqlite3
from collections import defaultdict
from contextlib import closing
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Query
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .analysis import analyze
from .graph import graph
from .evidence import evidence_notices
from pydantic import ValidationError
from .profiles import Mapping, Policy
from .schema import LIMIT, ingest, Event, Details, parse_json

ROOT = Path(__file__).resolve().parents[1]
app = FastAPI(title="BLACKBOX", docs_url=None, redoc_url=None)
app.add_middleware(
    TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"]
)


@app.middleware("http")
async def local_boundary(request: Request, call_next):
    origin = request.headers.get("origin")
    if request.method == "POST" and (
        (origin and origin != str(request.base_url).rstrip("/"))
        or request.headers.get("sec-fetch-site") == "cross-site"
    ):
        return PlainTextResponse("Cross-origin request denied", 403)
    response = await call_next(request)
    response.headers.update(
        {
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        }
    )
    return response


def connection():
    path = Path(os.environ.get("BLACKBOX_DB", ROOT / ".blackbox" / "cases.sqlite3"))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, name TEXT, payload TEXT)"
    )
    con.execute(
        "CREATE TABLE IF NOT EXISTS profiles (id TEXT PRIMARY KEY, kind TEXT, payload TEXT)"
    )
    return con


def save(raw, fmt, name, policy=None, mapping=None, preview=False, filename=None):
    try:
        events, duplicates = ingest(raw, fmt, mapping)
        if preview:
            return {
                "events": events[:3],
                "count": len(events),
                "duplicates": duplicates,
            }
        policy = policy or json.loads((ROOT / "app/policy.json").read_text())
        source = {"filename":filename, "sha256":hashlib.sha256(raw).hexdigest()}
        groups = defaultdict(list)
        for e in events:
            groups[e["session_id"], e["trace_id"]].append(e)
        saved = []
        with closing(connection()) as con, con:
            for group in groups.values():
                result = analyze(group, policy)
                result["graph"] = graph(group, result["findings"])
                if mapping:
                    result["mapping"] = mapping.model_dump()
                result["source_file"] = source
                result["name"] = name
                payload = json.dumps(result, sort_keys=True, ensure_ascii=True)
                key = hashlib.sha256(payload.encode()).hexdigest()[:24]
                con.execute(
                    "INSERT OR IGNORE INTO cases VALUES (?,?,?)", (key, name, payload)
                )
                saved.append(key)
        return {"ids": saved, "duplicates": duplicates}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


async def body(request, limit):
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > limit:
            raise HTTPException(413, "File exceeds size limit.")
        raw.extend(chunk)
    return bytes(raw)


@app.get("/api/profiles")
def profiles():
    with closing(connection()) as con:
        items = [
            dict(id=k, kind=t, settings=json.loads(s))
            for k, t, s in con.execute(
                "SELECT id,kind,payload FROM profiles ORDER BY rowid DESC"
            )
        ]
    return {
        "items": items,
        "baseline": json.loads((ROOT / "app/policy.json").read_text()),
        "targets": list(Event.model_fields)
        + ["details." + k for k in Details.model_fields],
    }


@app.post("/api/profiles/{kind}")
async def add_profile(kind: Literal["policy", "mapping"], request: Request):
    raw = await body(request, 65536)
    model = Policy if kind == "policy" else Mapping
    try:
        settings = model.model_validate(parse_json(raw)).model_dump(mode="json")
    except ValidationError as exc:
        err = exc.errors(include_input=False)[0]
        raise HTTPException(
            422, f"{'.'.join(map(str, err['loc']))}: {err['msg']}"
        ) from None
    except (ValueError, RecursionError):
        raise HTTPException(422, "Invalid settings JSON.") from None
    payload = json.dumps(settings, sort_keys=True)
    key = hashlib.sha256(payload.encode()).hexdigest()[:24]
    with closing(connection()) as con, con:
        con.execute(
            "INSERT OR IGNORE INTO profiles VALUES (?,?,?)", (key, kind, payload)
        )
    return {"id": key}


def settings(key, kind):
    if not key:
        return None
    with closing(connection()) as con:
        row = con.execute(
            "SELECT payload FROM profiles WHERE id=? AND kind=?", (key, kind)
        ).fetchone()
    if not row:
        raise HTTPException(422, "Unknown " + kind)
    return json.loads(row[0])


@app.post("/api/import/{fmt}")
async def upload(
    fmt: Literal["json", "jsonl"],
    request: Request,
    policy: str = "",
    mapping: str = "",
    preview: bool = False,
    filename: str | None = Query(None, max_length=255),
):
    raw = await body(request, LIMIT)
    transform = settings(mapping, "mapping")
    return save(
        raw,
        fmt,
        "Imported evidence",
        settings(policy, "policy"),
        Mapping.model_validate(transform) if transform else None,
        preview,
        filename.replace(chr(92), "/").split("/")[-1] if filename else None,
    )


@app.post("/api/demo/{name}")
def demo(name: Literal["normal_operations", "security_incident"]):
    return save(
        (ROOT / "demo" / (name + ".jsonl")).read_bytes(),
        "jsonl",
        "Ledger export" if name == "security_incident" else "Routine review",
        filename=name+".jsonl",
    )


@app.get("/api/search")
def search_events(q: str = Query(min_length=1,max_length=256), offset: int = Query(0,ge=0)):
    # Search normalized event values only. Case snapshots may reuse event IDs.
    sql = """
        SELECT c.id, c.name, e.value FROM cases AS c, json_each(c.payload,'$.events') AS e
        WHERE EXISTS (SELECT 1 FROM json_tree(e.value) AS field
                      WHERE field.type='text' AND field.atom=?)
        ORDER BY c.rowid DESC, CAST(e.key AS INTEGER)
        LIMIT 51 OFFSET ?
    """
    with closing(connection()) as con:
        rows = con.execute(sql,(q,offset)).fetchall()
    matches = []
    for case_id,name,payload in rows[:50]:
        event = json.loads(payload)
        matches.append({"case_id":case_id, "case_name":name, **{key:event[key] for key in
                        ("session_id","trace_id","event_id","agent_id","event_type","timestamp")}})
    return {"matches":matches,"more":len(rows)>50}


@app.get("/api/cases")
def cases():
    with closing(connection()) as con:
        return [
            {"id": k, "name": n, "trace": t}
            for k, n, t in con.execute(
                "SELECT id,name,json_extract(payload,'$.events[0].trace_id') FROM cases ORDER BY rowid DESC"
            )
        ]


@app.get("/api/cases/{key}")
def case(key: str):
    with closing(connection()) as con:
        row = con.execute("SELECT payload FROM cases WHERE id=?", (key,)).fetchone()
    if not row:
        raise HTTPException(404, "Investigation unavailable.")
    result = json.loads(row[0])
    result["graph"] = graph(result["events"], result["findings"])
    result.setdefault("source_file", None)
    result["evidence_notices"] = evidence_notices(result)
    return result


@app.get("/api/cases/{key}/report/{fmt}")
def report(key: str, fmt: Literal["md", "json"]):
    data = case(key)
    radius = data["radius"]
    ids = radius["event_ids"]
    data["executive_summary"] = (
        f"{radius['successful_actions']} recorded successful actions violated policy across {len(radius['agents'])} implicated agents."
    )
    headers = {"Content-Disposition": f'attachment; filename="blackbox-{key}.{fmt}"'}
    if fmt == "json":
        return JSONResponse(data, headers=headers)

    # Indented code blocks keep all imported text inert in Markdown viewers.
    def block(value):
        return "\n".join("    " + line for line in value.splitlines()) + "\n"

    lines = [
        "# BLACKBOX incident report",
        data["executive_summary"],
        "Severity: " + data["severity"],
        "## Summary evidence",
        block(json.dumps(ids or [e["event_id"] for e in data["events"]])),
        "## Observed blast radius",
        block(json.dumps(radius, indent=2)),
        "## Findings and remediation",
    ]
    for f in data["findings"]:
        lines.extend(["### " + f["title"], block(json.dumps(f, indent=2))])
    lines.extend(
        [
            "## Source file",
            block(json.dumps(data["source_file"] or "Unavailable for this investigation",indent=2)),
            "## Evidence completeness",
            block(json.dumps(data["evidence_notices"], indent=2)),
            "## Incident timeline",
            block("\n".join(json.dumps(e) for e in data["events"])),
            "## Investigation limitations",
            data["limitation"],
            "Recorded incident trigger",
            block(json.dumps(data["origin"] or "Unknown")),
        ]
    )
    return PlainTextResponse(
        "\n\n".join(lines) + "\n", headers=headers, media_type="text/markdown"
    )


app.mount("/", StaticFiles(directory=ROOT / "frontend", html=True), name="dashboard")
