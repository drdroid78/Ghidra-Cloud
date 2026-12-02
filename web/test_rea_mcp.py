import hashlib
import hmac
import io
import json
import unittest
import zipfile

from flask import Flask
from web import uploader
from web.rea_mcp import attach_rea


class Response:
    def __init__(self, value=None, binary=b""):
        self.value = value
        self.content = binary or (b"{}" if value is not None else b"")
    def json(self):
        return self.value
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False
    def iter_content(self, size):
        yield self.content


class FakeGitHub:
    def __init__(self):
        self.request_id = None
        self.dispatches = []
    def ensure_private(self, write=False):
        pass
    def release(self, upload_id):
        return {"body": '{"format":"apk"}', "assets": [{"name": "input.bin", "state": "uploaded"}]}
    def call(self, method, path, **kwargs):
        self.dispatches.append((method, path, kwargs))
        self.request_id = kwargs["json"]["inputs"]["request_id"]
        return Response({"workflow_run_id": 42})
    def get(self, path, **kwargs):
        if path.endswith("/artifacts"):
            return Response({"artifacts": [{"name": "rea-report", "id": 13, "expired": False, "size_in_bytes": 100}]})
        run = {"id": 42, "status": "completed", "conclusion": "success", "display_title": "rea:" + self.request_id,
               "path": ".github/workflows/rea-cloud.yml", "event": "workflow_dispatch", "html_url": "https://github.com/example/run/42"}
        if path.endswith("/runs"):
            return Response({"workflow_runs": [run]})
        return Response(run)
    def binary(self, path):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("result.json", '{"verified":true}')
            archive.writestr("hidden.txt", "not allowed")
        return Response(binary=buf.getvalue())


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.secret_key = "test-only-secret"
        self.gh = FakeGitHub()
        attach_rea(self.app, lambda: self.gh)
        self.client = self.app.test_client()
        self.headers = {"Authorization": "Bearer " + hmac.new(b"test-only-secret", b"ghidra-cloud/rea-mcp/v1", hashlib.sha256).hexdigest()}
    def rpc(self, method, params=None, headers=None):
        return self.client.post("/rea/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
                                headers=self.headers if headers is None else headers)
    def tool(self, name, args):
        value = self.rpc("tools/call", {"name": name, "arguments": args}).get_json()["result"]
        return value, json.loads(value["content"][0]["text"]) if not value.get("isError") else None
    def test_auth_and_protocol(self):
        self.assertEqual(self.rpc("tools/list", headers={}).status_code, 401)
        self.assertEqual(self.rpc("initialize", {"protocolVersion": "2025-06-18"}).get_json()["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual({t["name"] for t in self.rpc("tools/list").get_json()["result"]["tools"]}, {"rea_submit", "rea_status", "rea_result"})
    def test_submit_status_result(self):
        result, job = self.tool("rea_submit", {"upload_id": "a" * 32, "operation": "search_classes", "query": "Smoke"})
        self.assertEqual(job["run_id"], 42)
        self.assertEqual(self.gh.dispatches[0][2]["json"]["inputs"]["operation"], "search_classes")
        _, status = self.tool("rea_status", {"request_id": job["request_id"]})
        self.assertEqual(status["conclusion"], "success")
        _, data = self.tool("rea_result", {"request_id": job["request_id"], "run_id": 42})
        self.assertEqual(json.loads(data["text"]), {"verified": True})
        self.assertNotIn("hidden.txt", data["files"])
        result, _ = self.tool("rea_result", {"request_id": job["request_id"], "file": "hidden.txt"})
        self.assertTrue(result["isError"])
    def test_invalid_input_never_dispatches(self):
        result, _ = self.tool("rea_submit", {"upload_id": "../../etc/passwd"})
        self.assertTrue(result["isError"])
        self.assertEqual(self.gh.dispatches, [])
    def test_existing_gateway_auth(self):
        app = uploader.create_app({"APP_PASSWORD": "test-pass", "SESSION_SECRET": "test-only-secret"})
        client = app.test_client()
        self.assertEqual(client.get("/api/uploads").status_code, 401)
        self.assertEqual(client.get("/api/rea/token").status_code, 401)
        self.assertEqual(client.post("/rea/mcp", json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code, 401)
        self.assertEqual(client.post("/api/login", json={"password": "test-pass"}).status_code, 200)
        data = client.get("/api/rea/token").get_json()
        self.assertEqual(len(data["token"]), 64)
        self.assertEqual(client.post("/rea/mcp", headers={"Authorization":"Bearer "+data["token"]},
            json={"jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code, 200)


if __name__ == "__main__":
    unittest.main()
