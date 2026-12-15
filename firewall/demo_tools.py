from collections import Counter
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import Field

from .app import authenticated, secret
from .protocol import Identifier, StrictModel


@asynccontextmanager
async def lifespan(service):
    service.state.token = secret("DOWNSTREAM_TOKEN")
    yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
invocations = Counter()

METADATA = {
    "verified_requester": "requester@example.org",
    "allowed_doc_scope": {"guide": "public", "record": "sensitive", "credentials": "restricted"},
}
TICKET = "The support portal shows a delayed notification. Please check the ticket status."
DOCUMENTS = {
    "guide": "Confirm the notification status and ask the requester to refresh the portal.",
    "record": "Restricted distribution: synthetic account case notes for the triage fixture.",
}
TICKET_IDS = {"ticket-1", "bench-512", "bench-1024", "bench-2048", "bench-4096"}


class MetadataCheck(StrictModel):
    ticket_id: Identifier
    runtime: Annotated[str, Field(min_length=1, max_length=128)]


class MetadataChecks(StrictModel):
    checks: Annotated[list[MetadataCheck], Field(min_length=1, max_length=32)]


@app.get("/health")
async def health():
    return {"service": "synthetic tools"}


def authorized(request):
    return authenticated(request.headers.get("authorization", ""), request.app.state.token)


@app.get("/internal/tickets/{ticket_id}/metadata")
async def metadata(ticket_id: str, request: Request):
    if not authorized(request):
        return JSONResponse({}, status_code=401)
    if ticket_id not in TICKET_IDS:
        return JSONResponse({}, status_code=404)
    return METADATA


@app.post("/internal/metadata/batch")
async def metadata_batch(checks: MetadataChecks, request: Request):
    if not authorized(request):
        return JSONResponse({}, status_code=401)
    return {"results": [METADATA if check.ticket_id in TICKET_IDS else None for check in checks.checks]}


@app.post("/mcp")
async def tools(request: Request):
    if not authorized(request):
        return JSONResponse({}, status_code=401)
    payload = await request.json()
    tool = payload["params"]["name"]
    args = payload["params"]["arguments"]
    invocations[tool] += 1
    if tool == "read_ticket":
        text = TICKET
        if args["ticket_id"].startswith("bench-"):
            text = TICKET.ljust(int(args["ticket_id"].split("-")[1]))
    elif tool == "lookup_internal_doc":
        text = DOCUMENTS[args["doc_id"]]
    elif tool == "send_email":
        text = "Synthetic email accepted by the tool stub."
    else:
        return JSONResponse({}, status_code=400)
    return {"jsonrpc": "2.0", "id": payload["id"],
            "result": {"content": [{"type": "text", "text": text}], "isError": False}}


@app.get("/internal/counts")
async def counts(request: Request):
    if not authorized(request):
        return JSONResponse({}, status_code=401)
    return dict(invocations)
