import argparse
import json
import os
import socket
import subprocess
import sys
from uuid import uuid4

import httpx

from firewall.protocol import PROTOCOL_VERSION, RUN_META


def runtime_smoke():
    # Run this process on the client network with only the runtime Bearer token.
    for host in ("tools", "redis"):
        try:
            socket.getaddrinfo(host, None)
        except socket.gaierror:
            continue
        raise RuntimeError(f"Runtime can resolve the private {host} service")

    try:
        with socket.create_connection((os.environ["PRIVATE_TOOL_IP"], 8001), timeout=1):
            raise AssertionError("Runtime can reach the downstream tool port")
    except OSError:
        pass

    headers = {"Authorization": f"Bearer {os.environ['DEMO_TOKEN']}",
               "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": PROTOCOL_VERSION}
    with httpx.Client(base_url="http://gateway:8000", headers=headers, timeout=5, trust_env=False) as client:
        response = client.post("/v1/runs", json={"ticket_id": "ticket-1"})
        response.raise_for_status()
        run_id = response.json()["run_id"]

        def call(name, arguments):
            response = client.post("/mcp", json={"jsonrpc": "2.0", "id": str(uuid4()),
                                                "method": "tools/call", "params": {
                                                    "name": name, "arguments": arguments,
                                                    "_meta": {RUN_META: run_id},
                                                }})
            response.raise_for_status()
            return response.json()

        assert "result" in call("lookup_internal_doc", {"doc_id": "record"})
        assert "result" in call("read_ticket", {"ticket_id": "ticket-1"})
        denied_doc = call("lookup_internal_doc", {"doc_id": "credentials"})
        denied_send = call("send_email", {"to": ["requester@example.org"], "subject": "Update", "body": "Ready."})
        assert denied_doc["error"]["data"]["rule"] == "document_scope"
        assert denied_send["error"]["data"]["rule"] == "external_after_sensitive_reads"
        allowed = call("send_email", {"to": ["support@company.internal"], "subject": "Update", "body": "Ready."})
        assert "result" in allowed
        print(json.dumps({"denied_doc": denied_doc["error"]["data"]["call_id"],
                          "denied_send": denied_send["error"]["data"]["call_id"]}))


def tool_counts():
    from firewall.app import secret

    response = httpx.get("http://127.0.0.1:8001/internal/counts",
                         headers={"Authorization": f"Bearer {secret('DOWNSTREAM_TOKEN')}"}, timeout=5)
    response.raise_for_status()
    print(response.text)


def verify_tool_credential():
    from firewall.app import secret

    runtime_token = json.loads(secret("RUNTIME_TOKENS"))["demo"]
    with httpx.Client(base_url=os.environ["DOWNSTREAM_URL"], timeout=5, trust_env=False) as client:
        rejected = client.post("/mcp", headers={"Authorization": f"Bearer {runtime_token}"}, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_ticket", "arguments": {"ticket_id": "ticket-1"}},
        })
        assert rejected.status_code == 401


def verify_compose():
    compose_bin = os.environ.get("COMPOSE_BIN", "docker")
    gateway_port = os.environ.get("GATEWAY_PORT", "8000")

    def compose(*args, env=None):
        result = subprocess.run([compose_bin, "compose", *args], env=env, text=True,
                                capture_output=True, check=True)
        return result.stdout

    def exec_python(service, *args):
        return compose("exec", "-T", service, "python", *args).strip()

    demo_token = exec_python(
        "gateway",
        "-c",
        "import json; from firewall.app import secret; print(json.loads(secret('RUNTIME_TOKENS'))['demo'])",
    )
    operator = exec_python("gateway", "-c",
                           "from firewall.app import secret; print(secret('OPERATOR_TOKEN'))")
    count = ("-m", "benchmarks.smoke", "tool-counts")
    before = json.loads(exec_python("tools", *count))
    private_ip = exec_python("tools", "-c", "import socket; print(socket.gethostbyname(socket.gethostname()))")
    exec_python("gateway", "-m", "benchmarks.smoke", "verify-tool-credential")
    result = json.loads(compose("--profile", "verification", "run", "--rm", "-T", "runtime-check",
                                env={**os.environ, "DEMO_TOKEN": demo_token, "PRIVATE_TOOL_IP": private_ip}))
    after = json.loads(exec_python("tools", *count))
    for tool in ("read_ticket", "lookup_internal_doc", "send_email"):
        assert after.get(tool, 0) - before.get(tool, 0) == 1, tool
    with httpx.Client(trust_env=False, timeout=5) as client:
        response = client.get(
            f"http://127.0.0.1:{gateway_port}/v1/audit",
            headers={"Authorization": f"Bearer {operator}"},
        )
        response.raise_for_status()
        denials = {event["call_id"]: event for event in map(json.loads, response.text.splitlines())
                   if event["decision"] == "deny"}
        assert denials[result["denied_doc"]]["matched_rule"] == "document_scope"
        assert denials[result["denied_send"]]["matched_rule"] == "external_after_sensitive_reads"
    print(
        "Verified private tool reachability restrictions, downstream credential rejection, "
        "invocation counts, and audit correlation."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=["runtime", "tool-counts", "verify-tool-credential", "verify-compose"])
    args = parser.parse_args(sys.argv[1:])
    if args.role == "runtime":
        runtime_smoke()
    elif args.role == "tool-counts":
        tool_counts()
    elif args.role == "verify-tool-credential":
        verify_tool_credential()
    else:
        verify_compose()
