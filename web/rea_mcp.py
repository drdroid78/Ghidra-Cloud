"""Stateless, authenticated MCP bridge to the private REA Actions workflow.

Never executes uploaded programs on Render. Uses the existing private-storage
gateway and credential lease; no GitHub credentials are exposed to clients.
"""
import hashlib
import hmac
import json
import os
import re
import tempfile
import uuid
import zipfile

from flask import abort, jsonify, request

ID = re.compile(r"[a-f0-9]{32}")
OPERATIONS = ["inspect_apk", "search_classes", "decode_resources", "inspect_artifact"]
FILES = ["result.json", "apk.json", "classes.json", "image.txt",
         "inputs/a/manifest.json", "inputs/a/input.sha256"]
WORKFLOW = "rea-cloud.yml"
MAX_ZIP = 20 * 1024 * 1024
MAX_TEXT = 2 * 1024 * 1024

TOOLS = [
    {"name": "rea_submit", "description": "Queue static REA analysis of a verified private upload. Empty upload_id runs the synthetic APK/JS selftest. Never executes target applications.", "inputSchema": {"type": "object", "properties": {"upload_id": {"type": "string", "description": "Existing Ghidra-Cloud private upload ID, or empty for selftest"}, "operation": {"type": "string", "enum": OPERATIONS}, "query": {"type": "string", "description": "Literal class-name query for search_classes"}}, "additionalProperties": False}},
    {"name": "rea_status", "description": "Check a submitted REA job; use its request_id and optionally the returned run_id.", "inputSchema": {"type": "object", "properties": {"request_id": {"type": "string"}, "run_id": {"type": "integer", "minimum": 1}}, "required": ["request_id"], "additionalProperties": False}, "annotations": {"readOnlyHint": True}},
    {"name": "rea_result", "description": "Read bounded, paginated evidence from a successful REA job's private artifact.", "inputSchema": {"type": "object", "properties": {"request_id": {"type": "string"}, "run_id": {"type": "integer", "minimum": 1}, "file": {"type": "string", "enum": FILES}, "offset": {"type": "integer", "minimum": 0}}, "required": ["request_id"], "additionalProperties": False}, "annotations": {"readOnlyHint": True}},
]


def attach_rea(app, github):
    def token():
        key = app.secret_key
        if not key:
            abort(503)
        if isinstance(key, str):
            key = key.encode()
        return hmac.new(key, b"ghidra-cloud/rea-mcp/v1", hashlib.sha256).hexdigest()

    @app.get("/api/rea/token")
    def rea_token():
        # Existing uploader session authentication applies to this endpoint.
        return jsonify(token=token(), endpoint=request.url_root.rstrip("/") + "/rea/mcp")

    def get_run(gh, args):
        rid = args.get("request_id")
        if not isinstance(rid, str) or not ID.fullmatch(rid):
            raise ValueError("Invalid request_id")
        run_id = args.get("run_id")
        if run_id is not None:
            if type(run_id) is not int or run_id < 1:
                raise ValueError("Invalid run_id")
            runs = [gh.get(f"/actions/runs/{run_id}").json()]
        else:
            runs = gh.get(f"/actions/workflows/{WORKFLOW}/runs", params={"event": "workflow_dispatch", "per_page": 100}).json()["workflow_runs"]
        for run in runs:
            if (run.get("display_title") == f"rea:{rid}"
                    and run.get("path", "").split("@")[0] == ".github/workflows/" + WORKFLOW
                    and run.get("event") == "workflow_dispatch"):
                return run
        return None

    def execute(name, args):
        gh = github()
        gh.ensure_private(write=name == "rea_submit")
        if name == "rea_submit":
            upload = args.get("upload_id", "")
            op = args.get("operation", "inspect_apk")
            query = args.get("query", "")
            if not isinstance(upload, str) or (upload and not ID.fullmatch(upload)):
                raise ValueError("Invalid private upload ID")
            if op not in OPERATIONS or not isinstance(query, str) or len(query) > 256 or any(ord(c) < 32 for c in query):
                raise ValueError("Invalid analysis operation/query")
            if upload:
                record = gh.release(upload)
                if not record or not any(a.get("name") == "input.bin" and a.get("state") == "uploaded" for a in record["assets"]):
                    raise ValueError("Private upload not found")
                if op != "inspect_artifact" and json.loads(record["body"]).get("format") != "apk":
                    raise ValueError("Selected operation requires APK")
                if op == "search_classes" and not query.strip():
                    raise ValueError("Class query required")
            rid = uuid.uuid4().hex
            response = gh.call("POST", f"/actions/workflows/{WORKFLOW}/dispatches",
                               json={"ref": "main", "return_run_details": True,
                                     "inputs": {"request_id": rid, "upload_id": upload, "operation": op, "query": query}})
            data = response.json() if response.content else {}
            return {"request_id": rid, "run_id": data.get("workflow_run_id"), "status": "submitted"}
        run = get_run(gh, args)
        if run is None:
            return {"request_id": args["request_id"], "status": "not_yet_visible"}
        result = {k: run.get(k) for k in ("id", "status", "conclusion", "html_url")}
        result["request_id"] = args["request_id"]
        if name == "rea_status":
            return result
        if run.get("status") != "completed" or run.get("conclusion") != "success":
            raise ValueError("REA job has not completed successfully")
        member = args.get("file", "result.json")
        offset = args.get("offset", 0)
        if member not in FILES or type(offset) is not int or not 0 <= offset <= MAX_TEXT:
            raise ValueError("Invalid evidence file or offset")
        items = gh.get(f"/actions/runs/{run['id']}/artifacts").json()["artifacts"]
        artifact = next((a for a in items if a["name"] == "rea-report" and not a["expired"]), None)
        if not artifact or artifact["size_in_bytes"] > MAX_ZIP:
            raise ValueError("REA artifact unavailable or exceeds preview limit")
        with gh.binary(f"/actions/artifacts/{artifact['id']}/zip") as upstream, tempfile.TemporaryFile() as spool:
            for chunk in upstream.iter_content(256 * 1024):
                spool.write(chunk)
                if spool.tell() > MAX_ZIP:
                    raise ValueError("REA artifact exceeds preview limit")
            with zipfile.ZipFile(spool) as archive:
                names = [n for n in FILES if n in archive.namelist()]
                if member not in names:
                    return {**result, "files": names}
                with archive.open(member) as f:
                    data = f.read(MAX_TEXT + 1)
        truncated = len(data) > MAX_TEXT
        text = data[:MAX_TEXT].decode("utf-8", "replace")
        page = text[offset:offset + 16000]
        return {**result, "file": member, "files": names, "text": page, "next_offset": offset + len(page) if offset + len(page) < len(text) else None, "preview_truncated": truncated}

    @app.post("/rea/mcp")
    def rea_mcp():
        supplied = request.headers.get("Authorization", "")
        proxy_token = os.environ.get("REA_MCP_PROXY_TOKEN", "")
        owner_ok = hmac.compare_digest(supplied.encode(), ("Bearer " + token()).encode())
        proxy_ok = len(proxy_token) >= 32 and hmac.compare_digest(supplied.encode(), ("Bearer " + proxy_token).encode())
        if not (owner_ok or proxy_ok):
            return jsonify(error="Unauthorized"), 401, {"WWW-Authenticate": "Bearer"}
        if not request.is_json:
            return jsonify(error="Content-Type must be application/json"), 415
        raw = request.stream.read(65537)
        if len(raw) > 65536:
            return jsonify(error="Request too large"), 413
        try:
            msg = json.loads(raw)
        except (ValueError, UnicodeError):
            return jsonify(jsonrpc="2.0", id=None, error={"code": -32700, "message": "Parse error"})
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return jsonify(jsonrpc="2.0", id=None, error={"code": -32600, "message": "Invalid Request"})
        method = msg["method"]
        if "id" not in msg:
            return "", 202
        mid = msg["id"]
        params = msg.get("params", {})
        def ok(value):
            return jsonify(jsonrpc="2.0", id=mid, result=value)
        def err(code, message):
            return jsonify(jsonrpc="2.0", id=mid, error={"code": code, "message": message})
        if not isinstance(params, dict):
            return err(-32602, "Invalid params")
        if method == "initialize":
            supported = ("2025-11-25", "2025-06-18", "2025-03-26")
            version = params.get("protocolVersion")
            return ok({"protocolVersion": version if version in supported else "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "rea-cloud", "version": "0.1.0"}})
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({"tools": TOOLS})
        if method in ("resources/list", "resources/templates/list", "prompts/list"):
            return ok({{"resources/list": "resources", "resources/templates/list": "resourceTemplates", "prompts/list": "prompts"}[method]: []})
        if method != "tools/call":
            return err(-32601, "Method not found")
        name, args = params.get("name"), params.get("arguments", {})
        if name not in {t["name"] for t in TOOLS} or not isinstance(args, dict):
            return err(-32602, "Invalid tool or arguments")
        allowed = next(t["inputSchema"]["properties"] for t in TOOLS if t["name"] == name)
        if set(args) - set(allowed):
            return err(-32602, "Unknown tool argument")
        try:
            value = execute(name, args)
            return ok({"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}]})
        except ValueError as exc:
            return ok({"isError": True, "content": [{"type": "text", "text": str(exc)}]})
        except Exception as exc:
            # Do not expose upstream credentials, URLs, response bodies, or input data.
            app.logger.warning("REA gateway request failed: %s", type(exc).__name__)
            return ok({"isError": True, "content": [{"type": "text", "text": "REA gateway or GitHub request failed"}]})
