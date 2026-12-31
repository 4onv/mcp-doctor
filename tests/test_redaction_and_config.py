from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

SECRETS = ("test-user", "test-password", "test-query-token")


class EchoHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        host = self.headers.get("Host", "")
        body = f"request failed for http://{host}{self.path}; token test-query-token".encode()
        self.send_response(401)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture
def echo_port() -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def run(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_doctor",
            "--cwd",
            str(tmp_path),
            "--home",
            str(tmp_path),
            "--timeout-ms",
            "1000",
            *args,
        ],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
        timeout=20,
    )


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
@pytest.mark.parametrize(
    ("template", "redacted"),
    [
        ("not a url?token=test-query-token", "not a url?***"),
        ("http://test-user:test-password@127.0.0.1:1/mcp", "http://***:***@127.0.0.1:1/mcp"),
        (
            "ftp://test-user:test-password@127.0.0.1:1/mcp?token=test-query-token",
            "ftp://***:***@127.0.0.1:1/mcp?***",
        ),
        (
            "//test-user:test-password@localhost/mcp?token=test-query-token",
            "//***:***@localhost/mcp?***",
        ),
    ],
)
def test_url_credentials_are_redacted(
    tmp_path: Path, fmt: str, template: str, redacted: str
) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"remote": {"url": template}}}), encoding="utf-8"
    )
    result = run(tmp_path, "--format", fmt)
    assert result.returncode == 0, result.stderr
    output = result.stdout + result.stderr
    for secret in SECRETS:
        assert secret not in output
    if fmt != "sarif":
        assert redacted in output
    if fmt == "json":
        server = json.loads(result.stdout)["servers"][0]
        assert server["status"] == "error"


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_server_error_redacts_query(tmp_path: Path, echo_port: int, fmt: str) -> None:
    url = f"http://127.0.0.1:{echo_port}/mcp?token=test-query-token"
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"remote": {"url": url}}}), encoding="utf-8"
    )
    result = run(tmp_path, "--format", fmt)
    assert result.returncode == 0, result.stderr
    output = result.stdout + result.stderr
    assert "HTTP 401" in output
    assert "***" in output
    assert "test-query-token" not in output


def assert_invalid(tmp_path: Path, message: str) -> None:
    report_run = run(tmp_path, "--json")
    assert report_run.returncode == 0, report_run.stderr
    report = json.loads(report_run.stdout)
    assert any(".mcp.json" in warning and message in warning for warning in report["warnings"])
    assert report["summary"]["grade"] != "A"
    assert any("invalid or unreadable" in reason for reason in report["gradeReasons"])

    text = run(tmp_path)
    assert "warning:" in text.stdout or "Warnings:" in text.stdout
    assert "Grade: B" in text.stdout

    for grade in ("A", "F"):
        gated = run(tmp_path, "--json", "--min-grade", grade)
        assert gated.returncode != 0
        assert "invalid or unreadable configuration" in gated.stderr


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"{broken", ""),
        (b"\xff", ""),
        (b"[]", "expected a JSON object"),
        (b'{"mcpServers": []}', "'mcpServers' must be an object"),
        (b'{"mcpServers": null}', "'mcpServers' must be an object"),
        (b'{"mcpServers": "bad"}', "'mcpServers' must be an object"),
        (b'{"servers": false}', "'servers' must be an object"),
    ],
)
def test_invalid_config_fails_minimum_grade(tmp_path: Path, content: bytes, message: str) -> None:
    (tmp_path / ".mcp.json").write_bytes(content)
    assert_invalid(tmp_path, message)


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="requires a non-root POSIX user",
)
def test_unreadable_config_fails_minimum_grade(tmp_path: Path) -> None:
    config = tmp_path / ".mcp.json"
    config.write_text('{"mcpServers": {}}', encoding="utf-8")
    config.chmod(0)
    try:
        assert_invalid(tmp_path, "")
    finally:
        config.chmod(0o600)


@pytest.mark.parametrize(
    "content",
    [
        '{"mcpServers": {}}',
        '{"servers": {}}',
        '{"theme": "dark"}',
        '{"mcpServers": {"off": {"command": "echo", "disabled": true}}}',
    ],
)
def test_valid_config_passes_minimum_grade(tmp_path: Path, content: str) -> None:
    (tmp_path / ".mcp.json").write_text(content, encoding="utf-8")
    result = run(tmp_path, "--json", "--min-grade", "A")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["warnings"] == []
    assert report["summary"]["grade"] == "A"
