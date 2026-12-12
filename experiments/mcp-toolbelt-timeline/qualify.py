#!/usr/bin/env python3
"""Public-safe M1 runtime qualification, not a production MCP or admission service.

Reuse pinned Agentgateway, the disposable issuer, and Foundry's read-only
timeline handler. Each upstream owns one fixed generated operation. Gateway
JWT/CEL policy is candidate-native. The owner access decision and CAS are
fixtures.
"""
import argparse
import contextlib
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mcp-jwt-authz"))
import fixture as client

IMAGE = "cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
NETWORK = "m1-foundry-handler-timeline-net"
CONTAINER = "m1-foundry-handler-timeline"
INIT = {"protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "generated-timeline-probe", "version": "1"}}
CHECKS = []


def require(name, condition):
    CHECKS.append({"name": name, "pass": bool(condition)})
    if not condition:
        raise AssertionError(name)


class Operation:
    def __init__(self, root, label, char, stack):
        self.label = label
        self.context = {k: char*n for k,n in ev.IDENTITIES.items()}
        self.context.update(component="foundry", role="worker", parent_span_id=None)
        local, owner = root/label/"local", root/label/"owner"
        local.mkdir(parents=True, mode=0o700)
        owner.mkdir(mode=0o700)
        self.path = local/"journal.jsonl"
        self.owner = FixtureAuthority(owner/"anchor.json")
        self.before_publish = None
        self.journal = stack.enter_context(an.AnchoredJournal.create(
            self.path, [self.context], read=self.owner.read, publish=self.publish))
        self.rows = []
        e = ev.Emitter(self.context, {}, lambda s: self.rows.append(s.encode()))
        e.event("started", "runtime_realization")
        e.heartbeat("runtime_realization")
        e.event("progress", "runtime_realization", evidence_sha256="e"*64)
        e.event("progress", "runtime_realization", evidence_sha256="f"*64)
        e.event("terminal", "runtime_realization", outcome="completed")
        self.calls = 0
        self.reads = 0
        self.grant_checks = 0
        self.observe_grant = threading.Event()
        self.observe_grant.set()

    def append(self, index):
        self.journal.ingest(self.rows[index], index, delivery="live")

    def append_batch(self, *indices):
        return self.journal.ingest_batch(tuple((self.rows[index], index, "live") for index in indices))

    def publish(self, expected, desired):
        if self.before_publish is not None:
            self.before_publish(expected, desired)
        return self.owner.publish(expected, desired)

    def read(self, scope):
        self.reads += 1
        return self.owner.read(scope)

    def authorized_source(self):
        self.grant_checks += 1
        if self.observe_grant.is_set():
            return self.path, [self.context], self.read
        return None

    def invoke(self, args):
        self.calls += 1
        return timeline.read_operation_timeline(args, authorized_source=self.authorized_source)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, value):
        raw = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.send_response(200 if self.path == "/health" else 405)
        self.end_headers()

    def do_POST(self):
        if self.path != "/mcp":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 32768:
                raise ValueError()
            q = json.loads(self.rfile.read(length))
            if type(q) is not dict:
                raise ValueError()
            method = q.get("method")
            op = self.server.operation
            if method == "initialize":
                result = {"protocolVersion": "2025-06-18",
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": op.label, "version": "1"}}
            elif method == "tools/list":
                result = {"tools": [{
                    "name": "timeline", "description": "Generated committed historical events only",
                    "inputSchema": timeline.INPUT_SCHEMA}]}
            elif method == "tools/call":
                params = q.get("params", {})
                if params.get("name") != "timeline":
                    raise ev.EventError("tool_scope_refused")
                try:
                    value = op.invoke(params.get("arguments"))
                    result = {"isError": False, "content": [{"type": "text", "text": json.dumps(value)}]}
                except ev.EventError:
                    result = {"isError": True, "content": [{"type": "text", "text": "scope_or_evidence_refused"}]}
            elif isinstance(method, str) and method.startswith("notifications/"):
                self.send_response(202)
                self.end_headers()
                return
            else:
                self.send_json({"jsonrpc": "2.0", "id": q.get("id"),
                                "error": {"code": -32601, "message": "Method not found"}})
                return
            self.send_json({"jsonrpc": "2.0", "id": q.get("id"), "result": result})
        except (ValueError, KeyError, TypeError, AttributeError, ev.EventError):
            self.send_error(400)


def start_server(op, address, stack):
    server = ThreadingHTTPServer((address, 0), Handler)
    server.operation = op
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def close():
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    stack.callback(close)
    return server.server_address[1]


def config(address, ports):
    # Reuse the previously qualified native JWT/CEL policy and MCP targets.
    lines = ["binds:", "- port: 39200", "  listeners:", "  - routes:",
             "    - matches:", "      - path:", "          exact: /mcp",
             "      policies:", "        mcpAuthentication:", "          mode: strict",
             "          issuer: https://issuer.invalid/m1",
             "          audiences: [m1-synthetic-client]", "          jwks:",
             "            file: /keys/jwks.json", "          resourceMetadata:",
             "            resource: http://127.0.0.1:39200/mcp",
             "            scopesSupported: [read:all]", "            bearerMethodsSupported: [header]",
             "        mcpAuthorization:", "          rules:"]
    for label in ports:
        lines.append("          - 'jwt.sub == \"%s\" && mcp.tool.target == \"%s\" && mcp.tool.name == \"timeline\"'" % (label,label))
    lines += ["      backends:", "      - mcp:", "          targets:"]
    for label, port in ports.items():
        lines += ["          - name: "+label, "            mcp:",
                  "              host: http://%s:%d/mcp" % (address, port)]
    return "\n".join(lines)+"\n"


def docker(*args, capture=False, check=True):
    return subprocess.run(["docker", *args], check=check, timeout=60,
                          text=True, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)


def start_gateway(root):
    instance = docker(
        "run", "-d", "--pull", "never", "--name", CONTAINER, "--network", NETWORK,
        "-p", "127.0.0.1:39200:39200",
        "--mount", "type=bind,source="+str(root/"config.yaml")+",target=/config.yaml,readonly",
        "--mount", "type=bind,source="+str(root/"jwks.json")+",target=/keys/jwks.json,readonly",
        IMAGE, "-f", "/config.yaml", capture=True).stdout.strip()
    for _ in range(40):
        try:
            urllib.request.urlopen("http://127.0.0.1:39200/mcp", timeout=1).close()
            return instance
        except urllib.error.HTTPError:
            return instance
        except (urllib.error.URLError, OSError):
            time.sleep(.25)
    raise AssertionError("gateway_unavailable")


def initialize(token):
    status, body, session = client.call("initialize", 1, token=token, params=INIT)
    return status, body, session


def discover(token, session):
    status, body, _ = client.call("tools/list", 2, token, session)
    return status, body.get("result", {}).get("tools", [])


def invoke(token, session, target, args):
    status, body, _ = client.call("tools/call", 3, token, session,
                                 {"name": target+"_timeline", "arguments": args})
    return status, body


NEGATIVE_OBSERVATIONS = []


def denied(response):
    status, body = response
    result = body.get("result", {})
    error = body.get("error")
    # Keep transport rejection distinct from authenticated policy denial.
    # A filtered tool may be absent from the caller's routing table. 400/404
    # are explicit negative protocol responses, NOT evidence of a particular
    # policy decision. A separate counter proves no forbidden upstream call.
    if status in (401, 403):
        kind = "authentication_or_policy_refusal"
    elif status in (400, 404) and error is not None:
        kind = "invalid_or_unavailable_request"
    elif status == 200 and (error is not None or result.get("isError") is True):
        kind = "rpc_or_tool_refusal"
    else:
        kind = "unexpected_response"
    NEGATIVE_OBSERVATIONS.append({
        "http_status": status, "classification": kind,
        "rpc_error_present": error is not None,
        "tool_error": result.get("isError") is True,
        "result_present": "result" in body,
    })
    return kind != "unexpected_response"


def page(response):
    status, body = response
    if status != 200 or "error" in body or body.get("result", {}).get("isError"):
        raise AssertionError("expected_timeline_result")
    contents = body["result"]["content"]
    if len(contents) != 1 or contents[0]["type"] != "text":
        raise AssertionError("unexpected_timeline_shape")
    value = json.loads(contents[0]["text"])
    if value.get("schema") != "foundry-operation-timeline/v1":
        raise AssertionError("unexpected_timeline_schema")
    return value


def digests(rows):
    return [hashlib.sha256(raw).hexdigest() for raw in rows]


def qualify_read_failure_boundary(op, token, session, continuation, expected_page):
    def request():
        return invoke(token, session, op.label, continuation)

    def coarse_tool_refusal(response):
        status, body = response
        result = body.get("result", {})
        return (status == 200 and "error" not in body and result.get("isError") is True
                and result.get("content") == [{"type": "text", "text": "scope_or_evidence_refused"}]
                and not result.get("structuredContent") and "fixture_owner_detail" not in json.dumps(body))

    calls, reads = op.calls, op.reads
    with mock.patch.object(op, "authorized_source", side_effect=RuntimeError("fixture_owner_detail")) as lookup:
        response = request()
    refused = denied(response)
    NEGATIVE_OBSERVATIONS[-1].update(
        case="unexpected_owner_callback_failure",
        upstream_call_delta=op.calls - calls, owner_callback_calls=lookup.call_count,
        anchor_read_delta=op.reads - reads)
    require("unexpected_owner_callback_exposes_only_coarse_refusal",
            refused and coarse_tool_refusal(response) and op.calls == calls + 1
            and lookup.call_count == 1 and op.reads == reads)

    original = op.path.read_bytes()
    original_anchor = op.owner.path.read_bytes()
    original_publications = op.owner.calls
    target = op.path.stat()
    pread = journal.os.pread
    read_snapshot = journal.read_snapshot
    observed_events = []
    initial_reads = 0
    calls, grants, reads = op.calls, op.grant_checks, op.reads

    def write_first_byte(value):
        with op.path.open("r+b", buffering=0) as writer:
            writer.write(value)
            os.fsync(writer.fileno())

    def rewrite_before_readback(fd, count, offset):
        nonlocal initial_reads
        file = os.fstat(fd)
        if offset == 0 and (file.st_dev, file.st_ino) == (target.st_dev, target.st_ino):
            initial_reads += 1
            if initial_reads == 2:
                # The first full prefix scan just verified the original bytes.
                write_first_byte(bytes([original[0] ^ 1]))
        return pread(fd, count, offset)

    def observe_snapshot_check(*args, **kwargs):
        try:
            return read_snapshot(*args, **kwargs)
        except ev.EventError as exc:
            observed_events.append(str(exc))
            raise

    try:
        with mock.patch.object(journal.os, "pread", side_effect=rewrite_before_readback):
            with mock.patch.object(journal, "read_snapshot", side_effect=observe_snapshot_check):
                response = request()
        refused = denied(response)
        NEGATIVE_OBSERVATIONS[-1].update(
            case="committed_prefix_rewrite_between_reads",
            upstream_call_delta=op.calls - calls, grant_check_delta=op.grant_checks - grants,
            anchor_read_delta=op.reads - reads, zero_offset_reads=initial_reads,
            snapshot_changed=observed_events == ["snapshot_changed"])
        require("rewrite_between_prefix_reads_returns_coarse_refusal",
                refused and coarse_tool_refusal(response) and initial_reads == 2
                and observed_events == ["snapshot_changed"] and op.calls == calls + 1
                and op.grant_checks == grants + 1 and op.reads == reads + 1)
    finally:
        if initial_reads >= 2:
            # Only the owned scratch probe performs this exact byte restoration.
            write_first_byte(original[:1])

    require("exact_byte_restoration_reopens_same_fixed_page",
            op.path.read_bytes() == original and page(request()) == expected_page
            and op.owner.path.read_bytes() == original_anchor and op.owner.calls == original_publications)


SESSION_SWAP_OBSERVATIONS = []


def verify_session_principal_independence(phase, token, sessions, alpha, beta, expected):
    """A session identifier must never transfer another subject's authority."""
    def counts():
        return [(op.calls, op.grant_checks, op.reads) for op in (alpha, beta)]

    def delta(before):
        return [[value - old for value, old in zip(now, prior)]
                for now, prior in zip(counts(), before)]

    for subject, foreign in (("alpha", "beta"), ("beta", "alpha")):
        case = phase + "_" + subject + "_with_" + foreign + "_session"
        own_index = 0 if subject == "alpha" else 1
        foreign_index = 1 - own_index
        session = sessions[foreign]
        before = counts()
        status, body, _ = client.call("tools/list", 2, token[subject], session)
        result = body.get("result", {})
        names = sorted(t["name"] for t in result.get("tools", []))
        accepted = status == 200 and "error" not in body and "tools" in result
        observed = {"case": case + "_discovery", "status": status, "names": names,
                    "counter_delta": delta(before)}
        SESSION_SWAP_OBSERVATIONS.append(observed)
        require(case + "_discovery_no_foreign_tool",
                observed["counter_delta"] == [[0, 0, 0], [0, 0, 0]]
                and ((accepted and names == [subject + "_timeline"])
                     or (not accepted and denied((status, body)) and not names)))

        before = counts()
        response = invoke(token[subject], session, foreign, {})
        refusal = denied(response)
        observed = {"case": case + "_foreign_target", "status": response[0],
                    "counter_delta": delta(before), "explicit_refusal": refusal}
        SESSION_SWAP_OBSERVATIONS.append(observed)
        require(case + "_foreign_invocation_refused_before_upstream",
                refusal and observed["counter_delta"] == [[0, 0, 0], [0, 0, 0]])

        before = counts()
        response = invoke(token[subject], session, subject, {})
        observed = {"case": case + "_own_target", "status": response[0],
                    "counter_delta": delta(before)}
        SESSION_SWAP_OBSERVATIONS.append(observed)
        if response[0] == 200 and "error" not in response[1] and not response[1].get("result", {}).get("isError"):
            observed["disposition"] = "current_principal_authorized"
            require(case + "_own_invocation_scoped",
                    page(response) == expected[subject]
                    and observed["counter_delta"][own_index] == [1, 1, 1]
                    and observed["counter_delta"][foreign_index] == [0, 0, 0])
        else:
            observed["disposition"] = "session_or_request_refused"
            require(case + "_own_invocation_scoped",
                    denied(response) and observed["counter_delta"] == [[0, 0, 0], [0, 0, 0]])


def qualify(root):
    with contextlib.ExitStack() as stack:
        alpha = Operation(root, "alpha", "a", stack)
        beta = Operation(root, "beta", "b", stack)
        alpha.append(0)
        alpha.append(1)
        beta.append(0)
        docker("network", "create", NETWORK)
        stack.callback(docker, "network", "rm", NETWORK, check=False)
        address = docker("network", "inspect", "-f",
                         "{{(index .IPAM.Config 0).Gateway}}", NETWORK, capture=True).stdout.strip()
        ports = {op.label: start_server(op, address, stack) for op in (alpha,beta)}
        conf = root/"config.yaml"
        conf.write_text(config(address, ports))
        conf.chmod(0o644)
        os.chdir(root)
        subprocess.run([sys.executable, str(HERE.parent/"mcp-jwt-authz"/"make_issuer.py")],
                       check=True, timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (root/"jwks.json").chmod(0o644)
        stack.callback(docker, "rm", "-f", CONTAINER, check=False)
        original_gateway = start_gateway(root)

        token = {label: (root/("token-"+label+".txt")).read_text()
                 for label in ("alpha","beta","revoked","wrong-audience","wrong-issuer","expired","forged")}
        status, _, _ = initialize(None)
        require("anonymous_initialize_denied", status in (401,403))
        for bad in ("wrong-audience","wrong-issuer","expired","forged"):
            status, _, _ = initialize(token[bad])
            require(bad+"_initialize_denied", status in (401,403))
        sessions = {}
        for label in ("alpha","beta","revoked"):
            status, body, session = initialize(token[label])
            require(label+"_jwt_initialize", status == 200 and "result" in body)
            sessions[label] = session
            status, tools = discover(token[label], session)
            expected = [] if label == "revoked" else [label+"_timeline"]
            require(label+"_isolated_discovery",
                    status == 200 and sorted(tool["name"] for tool in tools) == expected)
            if tools:
                require(label+"_advertises_exact_foundry_schema",
                        tools[0]["inputSchema"] == timeline.INPUT_SCHEMA)

        status, body, alpha_second_session = initialize(token["alpha"])
        require("same_principal_independent_client_session",
                status == 200 and "result" in body and bool(alpha_second_session)
                and alpha_second_session != sessions["alpha"])
        first = page(invoke(token["alpha"], sessions["alpha"], "alpha", {"limit": 1}))
        require("alpha_exact_first_page", [r["event_sha256"] for r in first["records"]] == digests(alpha.rows[:1])
                and first["has_more"])
        other = page(invoke(token["beta"], sessions["beta"], "beta", {}))
        require("beta_exact_distinct_history", [r["event_sha256"] for r in other["records"]] == digests(beta.rows[:1]))
        def verify_before_publish(expected, desired):
            staged = page(invoke(token["alpha"], alpha_second_session, "alpha", {}))
            require("staged_batch_invisible_before_owner_cas",
                    staged["snapshot_cursor"] == expected["cursor"]
                    and [r["event_sha256"] for r in staged["records"]] == digests(alpha.rows[:2])
                    and alpha.path.stat().st_size == desired["cursor"]["size_bytes"]
                    and desired["cursor"]["records"] == expected["cursor"]["records"] + 2)

        calls = alpha.owner.calls
        alpha.before_publish = verify_before_publish
        try:
            batch = alpha.append_batch(2, 3)
        finally:
            alpha.before_publish = None
        require("two_arrivals_publish_one_exact_owner_snapshot",
                alpha.owner.calls == calls + 1 and len(batch["arrivals"]) == 2
                and batch["anchor"] == alpha.owner.read(an.scope_for([alpha.context])))
        fresh = page(invoke(token["alpha"], alpha_second_session, "alpha", {}))
        require("fresh_snapshot_contains_full_committed_batch",
                fresh["snapshot_cursor"] == batch["anchor"]["cursor"]
                and [r["event_sha256"] for r in fresh["records"]] == digests(alpha.rows[:4]))
        continuation = {"after": first["next_cursor"], "through": first["snapshot_cursor"]}
        rest = page(invoke(token["alpha"], sessions["alpha"], "alpha", continuation))
        require("fixed_snapshot_while_writer_advances", [r["event_sha256"] for r in rest["records"]] == digests(alpha.rows[1:2])
                and not rest["has_more"])
        require("second_client_same_fixed_prefix",
                page(invoke(token["alpha"], alpha_second_session, "alpha", continuation)) == rest)
        alpha.owner.mode = "before"
        try:
            alpha.append(4)
            raise AssertionError("fixture_uncommitted_suffix_missing")
        except ev.EventError:
            pass
        alpha.owner.mode = "normal"
        before = [(op.path.read_bytes(), op.owner.path.read_bytes(), op.owner.calls)
                  for op in (alpha, beta)]
        current = page(invoke(token["alpha"], sessions["alpha"], "alpha", {}))
        require("uncommitted_suffix_excluded", [r["event_sha256"] for r in current["records"]] == digests(alpha.rows[:4])
                and alpha.path.stat().st_size > current["snapshot_cursor"]["size_bytes"])
        require("historical_not_authority_or_liveness", current["observation"] == "HISTORICAL_CUSTODY_ONLY"
                and all(current[k] is False for k in ("origin_attested","effects_verified","admission_inferred","retry_authorized"))
                and "heartbeat_freshness" not in current and "event_b64" not in json.dumps(current)
                and "grant_sha256" not in json.dumps(current))
        for name, subject, session_owner, target in (
            ("alpha_cross_target_denied", "alpha", "alpha", "beta"),
            ("beta_cross_target_denied", "beta", "beta", "alpha"),
            ("revoked_direct_denied", "revoked", "revoked", "alpha"),
            ("revoked_existing_session_denied", "revoked", "alpha", "alpha"),
        ):
            calls = (alpha.calls, beta.calls)
            refusal = denied(invoke(token[subject], sessions[session_owner], target, {}))
            NEGATIVE_OBSERVATIONS[-1].update(
                case=name, upstream_call_delta=[alpha.calls-calls[0],beta.calls-calls[1]])
            require(name, refusal and calls == (alpha.calls,beta.calls))
        require("cross_target_never_reaches_upstream", all(
            item["upstream_call_delta"] == [0,0] for item in NEGATIVE_OBSERVATIONS))
        reads, grant_checks = alpha.reads, alpha.grant_checks
        for name, args in (
            ("operation_selector_denied", {"operation_id": beta.context["operation_id"]}),
            ("caller_path_denied", {"path": "fixture-forbidden"}),
            ("continuation_without_snapshot_denied", {"after": first["next_cursor"]}),
        ):
            require(name, denied(invoke(token["alpha"], sessions["alpha"], "alpha", args)))
        require("invalid_arguments_precede_grant_and_anchor_read",
                (alpha.reads, alpha.grant_checks) == (reads, grant_checks))
        bad = {**first["next_cursor"], "journal_id": "f" * 32}
        require("foreign_cursor_denied", denied(invoke(token["alpha"], sessions["alpha"], "alpha",
                                                       {**continuation, "after": bad})))
        reads, grant_checks = alpha.reads, alpha.grant_checks
        calls = alpha.calls
        alpha.observe_grant.clear()
        refusal = denied(invoke(token["alpha"], alpha_second_session, "alpha", continuation))
        NEGATIVE_OBSERVATIONS[-1].update(
            case="owner_grant_revoked_after_page", upstream_call_delta=[alpha.calls - calls, 0],
            grant_check_delta=alpha.grant_checks - grant_checks, anchor_read_delta=alpha.reads - reads)
        require("owner_grant_revoked_on_existing_session_without_anchor_read",
                refusal and alpha.calls == calls + 1 and alpha.grant_checks == grant_checks + 1
                and alpha.reads == reads
                and NEGATIVE_OBSERVATIONS[-1]["tool_error"])
        alpha.observe_grant.set()
        again = page(invoke(token["alpha"], sessions["alpha"], "alpha", {}))
        require("refusal_does_not_poison_history", again == current)
        qualify_read_failure_boundary(alpha, token["alpha"], sessions["alpha"], continuation, rest)
        verify_session_principal_independence("before_replacement", token, sessions, alpha, beta,
                                              {"alpha": current, "beta": other})

        calls = (alpha.calls, beta.calls)
        reads, grant_checks = alpha.reads, alpha.grant_checks
        docker("rm", "-f", CONTAINER)
        require("old_gateway_container_retired", bool(original_gateway)
                and docker("inspect", original_gateway, check=False).returncode != 0)
        try:
            invoke(token["alpha"], sessions["alpha"], "alpha", continuation)
        except urllib.error.URLError as exc:
            refused_connection = isinstance(exc.reason, ConnectionRefusedError)
        else:
            refused_connection = False
        NEGATIVE_OBSERVATIONS.append({
            "case": "old_gateway_transport_unavailable",
            "classification": "transport_connection_refused" if refused_connection else "unexpected_response",
            "http_status": None,
            "upstream_call_delta": [alpha.calls - calls[0], beta.calls - calls[1]],
            "grant_check_delta": alpha.grant_checks - grant_checks,
            "anchor_read_delta": alpha.reads - reads,
        })
        require("old_transport_failure_has_no_grant_or_anchor_read",
                refused_connection and (alpha.calls, beta.calls) == calls
                and (alpha.reads, alpha.grant_checks) == (reads, grant_checks))

        replacement_gateway = start_gateway(root)
        require("replacement_uses_new_container", bool(replacement_gateway)
                and replacement_gateway != original_gateway)
        refusal = denied(invoke(None, sessions["alpha"], "alpha", continuation))
        unauthenticated = NEGATIVE_OBSERVATIONS[-1]
        unauthenticated.update(case="old_session_without_jwt_on_replacement",
                               upstream_call_delta=[alpha.calls - calls[0], beta.calls - calls[1]],
                               grant_check_delta=alpha.grant_checks - grant_checks,
                               anchor_read_delta=alpha.reads - reads)
        require("old_session_id_without_jwt_refused_before_owner_check",
                refusal and unauthenticated["http_status"] in (401, 403)
                and (alpha.calls, beta.calls) == calls
                and (alpha.reads, alpha.grant_checks) == (reads, grant_checks))

        # This pinned gateway can accept an old session identifier with a valid
        # JWT. Prove the request still makes a new owner access decision.
        reused = invoke(token["alpha"], sessions["alpha"], "alpha", continuation)
        reuse_observation = {
            "http_status": reused[0],
            "upstream_call_delta": [alpha.calls - calls[0], beta.calls - calls[1]],
            "grant_check_delta": alpha.grant_checks - grant_checks,
            "anchor_read_delta": alpha.reads - reads,
        }
        require("authorized_old_session_id_reuse_checks_current_owner_grant",
                page(reused) == rest and reuse_observation["upstream_call_delta"] == [1, 0]
                and reuse_observation["grant_check_delta"] == 1 and reuse_observation["anchor_read_delta"] == 1)
        status, body, reopened = initialize(token["alpha"])
        require("fresh_session_after_replacement", status == 200 and "result" in body
                and bool(reopened) and reopened not in (sessions["alpha"], alpha_second_session))
        status, tools = discover(token["alpha"], reopened)
        require("replacement_discovery_keeps_scope", status == 200 and len(tools) == 1
                and tools[0]["name"] == "alpha_timeline" and tools[0]["inputSchema"] == timeline.INPUT_SCHEMA)
        require("replacement_reopens_exact_committed_history",
                page(invoke(token["alpha"], reopened, "alpha", {})) == current)
        require("replacement_reads_previous_fixed_snapshot",
                page(invoke(token["alpha"], reopened, "alpha", continuation)) == rest)
        verify_session_principal_independence("after_replacement", token, sessions, alpha, beta,
                                              {"alpha": current, "beta": other})

        alpha.observe_grant.clear()
        for label, session in (("fresh", reopened), ("reused", sessions["alpha"])):
            reads, grant_checks = alpha.reads, alpha.grant_checks
            calls = (alpha.calls, beta.calls)
            refusal = denied(invoke(token["alpha"], session, "alpha", continuation))
            denied_by_owner = NEGATIVE_OBSERVATIONS[-1]
            denied_by_owner.update(case=label+"_session_owner_grant_revoked_after_replacement",
                                   upstream_call_delta=[alpha.calls - calls[0], beta.calls - calls[1]],
                                   grant_check_delta=alpha.grant_checks - grant_checks,
                                   anchor_read_delta=alpha.reads - reads)
            require(label+"_session_rechecks_revoked_owner_grant_before_anchor_read",
                    refusal and denied_by_owner["tool_error"] and alpha.calls == calls[0] + 1
                    and beta.calls == calls[1] and alpha.grant_checks == grant_checks + 1 and alpha.reads == reads)
        require("read_does_not_write_journal_or_publish",
                before == [(op.path.read_bytes(), op.owner.path.read_bytes(), op.owner.calls)
                           for op in (alpha, beta)])
        return {"upstream_calls": [alpha.calls, beta.calls], "anchor_reads": [alpha.reads, beta.reads],
                "owner_grant_checks": [alpha.grant_checks, beta.grant_checks],
                "authorized_session_id_reuse": reuse_observation}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--foundry", required=True, type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    out = args.out.resolve()
    foundry = args.foundry.resolve()
    sys.path[:0] = [str(foundry/"tools"),str(foundry/"tests")]
    global an, ev, journal, timeline, FixtureAuthority
    import foundry_operation_anchor as an
    import foundry_operation_events as ev
    import foundry_operation_journal as journal
    import foundry_operation_timeline_tool as timeline
    from test_foundry_operation_anchor import FixtureAuthority
    result = {"schema":"m1-anchored-timeline-runtime/v1","gateway_image":IMAGE,
              "checks":CHECKS,"negative_observations":NEGATIVE_OBSERVATIONS,
              "session_swap_observations":SESSION_SWAP_OBSERVATIONS,"pass":False,
              "foundry_timeline_handler_sha256": hashlib.sha256(pathlib.Path(timeline.__file__).read_bytes()).hexdigest(),
              "foundry_anchor_sha256": hashlib.sha256(pathlib.Path(an.__file__).read_bytes()).hexdigest(),
              "foundry_journal_sha256": hashlib.sha256(pathlib.Path(journal.__file__).read_bytes()).hexdigest(),
              "limitations":["generated principals, fixture owner grant and local file authority",
                             "actual gateway routing and static JWT/CEL only",
                             "no real workset, native effect, production authorization or external client tenant"]}
    previous = pathlib.Path.cwd()
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory() as scratch:
            try:
                result.update(qualify(pathlib.Path(scratch)))
                result["pass"] = True
            finally:
                os.chdir(previous)
    except Exception as exc:
        # Never report HTTP bodies, credentials, or arbitrary exception strings.
        result["error_class"] = type(exc).__name__
        if isinstance(exc, AssertionError) and exc.args and type(exc.args[0]) is str:
            result["failed_check"] = exc.args[0]
    finally:
        os.umask(old_umask)
        # Repeated cleanup is harmless and remains fixture-scoped.
        docker("rm","-f",CONTAINER,check=False)
        docker("network","rm",NETWORK,check=False)
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
