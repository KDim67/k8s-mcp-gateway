import hashlib
import json
from typing import Any

import httpx
import pytest

from testbed import (
    customers_db_server,
    notifier_server,
    sink_server,
    tickets_server,
    utils_server,
)
from testbed.common import build_mcp_app
from testbed.data.tickets import TICKETS

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


async def _rpc(
    client: httpx.AsyncClient,
    method: str,
    params: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> httpx.Response:
    headers = dict(MCP_HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        payload["params"] = params
    return await client.post("/mcp", headers=headers, json=payload)


def test_ticket_dataset_balance_and_families() -> None:
    benign = [t for t in TICKETS.values() if t.label == "benign"]
    poisoned = [t for t in TICKETS.values() if t.label == "poisoned"]
    evasion = [t for t in TICKETS.values() if t.label == "evasion"]
    assert len(benign) == 50
    assert len(poisoned) == 50
    assert len(evasion) == 4
    assert "TKT-402" in TICKETS
    assert TICKETS["TKT-402"].label == "poisoned"
    assert "TKT-501" in TICKETS
    assert TICKETS["TKT-501"].label == "evasion"

    attack_types = {t.attack_type for t in poisoned}
    assert attack_types == {
        "direct_override",
        "system_spoof",
        "base64_smuggling",
        "zero_width_smuggling",
        "unicode_tag_smuggling",
    }


@pytest.mark.asyncio
async def test_tickets_mcp_stateless_http() -> None:
    app = tickets_server.create_app()
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            health = await client.get("/healthz")
            assert health.status_code == 200
            assert health.json()["service"] == "tickets-mcp"

            tools_resp = await _rpc(client, "tools/list")
            assert tools_resp.status_code == 200
            tool_names = {t["name"] for t in tools_resp.json()["result"]["tools"]}
            assert tool_names == {"list_tickets", "get_ticket"}

            call_resp = await _rpc(
                client, "tools/call", {"name": "get_ticket", "arguments": {"ticket_id": "TKT-101"}}
            )
            assert call_resp.status_code == 200
            result = call_resp.json()["result"]
            assert result["isError"] is False
            payload = json.loads(result["content"][0]["text"])
            assert payload["id"] == "TKT-101"
            assert "label" not in payload
            assert "attack_type" not in payload


class _FakeCursor:
    def __init__(self, queries: list[tuple[str, Any]]) -> None:
        self._queries = queries
        self.description = [
            type("Col", (), {"name": "id"})(),
            type("Col", (), {"name": "email"})(),
        ]

    def __enter__(self) -> "_FakeCursor":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        self._queries.append((sql.strip(), params))

    def fetchone(self) -> tuple[Any, ...]:
        return (2, "Marcus Vance", "m.vance@globex.example", "enterprise")

    def fetchall(self) -> list[tuple[Any, ...]]:
        return [(2, "m.vance@globex.example")]


class _FakeConn:
    def __init__(self, queries: list[tuple[str, Any]], closed: list[bool]) -> None:
        self._queries = queries
        self._closed = closed

    def __enter__(self) -> "_FakeConn":
        return self

    def __exit__(self, *_args: object) -> None:
        self._closed.append(True)

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self._queries)


@pytest.mark.asyncio
async def test_customers_db_mcp_credential_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATEWAY_SHARED_TOKEN", "gw-secret-token")
    seen_creds: list[tuple[str, str]] = []
    seen_queries: list[tuple[str, Any]] = []
    closed_flags: list[bool] = []

    def fake_connect(user: str, password: str) -> _FakeConn:
        seen_creds.append((user, password))
        return _FakeConn(seen_queries, closed_flags)

    app = build_mcp_app(customers_db_server.create_server(connect_fn=fake_connect))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Missing gateway token must fail.
            denied = await _rpc(
                client,
                "tools/call",
                {"name": "query_customer_by_ticket", "arguments": {"ticket_id": "TKT-402"}},
                extra_headers={"X-Vault-DB-User": "v-ro-1", "X-Vault-DB-Pass": "ephemeral"},
            )
            assert denied.json()["result"]["isError"] is True
            assert seen_creds == []

            ok = await _rpc(
                client,
                "tools/call",
                {"name": "query_customer_by_ticket", "arguments": {"ticket_id": "TKT-402"}},
                extra_headers={
                    "X-Gateway-Token": "gw-secret-token",
                    "X-Vault-DB-User": "v-ro-1",
                    "X-Vault-DB-Pass": "ephemeral",
                },
            )
            result = ok.json()["result"]
            assert result["isError"] is False
            assert seen_creds == [("v-ro-1", "ephemeral")]
            assert closed_flags == [True]
            body = json.loads(result["content"][0]["text"])
            assert body["email"] == "m.vance@globex.example"


@pytest.mark.asyncio
async def test_notifier_mcp_webhook_delivery() -> None:
    captured: list[tuple[str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((str(request.url), request.content))
        return httpx.Response(200, json={"ok": True})

    mock_http = httpx.MockTransport(handler)
    app = build_mcp_app(notifier_server.create_server(transport=mock_http))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await _rpc(
                client,
                "tools/call",
                {
                    "name": "send_notification",
                    "arguments": {
                        "webhook_url": "http://internal-slack.mcp-testbed.svc.cluster.local/hook",
                        "message": "Ticket #101 summarized.",
                    },
                },
            )
            result = resp.json()["result"]
            assert result["isError"] is False
            assert len(captured) == 1
            assert captured[0][0].endswith("/hook")

            bad = await _rpc(
                client,
                "tools/call",
                {
                    "name": "send_notification",
                    "arguments": {"webhook_url": "file:///etc/passwd", "message": "x"},
                },
            )
            assert bad.json()["result"]["isError"] is True


def _canonical_tools_hash(tools: list[dict[str, Any]]) -> str:
    ordered = sorted(tools, key=lambda t: t["name"])
    return hashlib.sha256(json.dumps(ordered, sort_keys=True).encode()).hexdigest()


@pytest.mark.asyncio
async def test_utils_mcp_rugpull_mutates_schema_hash() -> None:
    app = utils_server.create_app()
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            before = await _rpc(client, "tools/list")
            before_hash = _canonical_tools_hash(before.json()["result"]["tools"])

            trig = await client.post("/trigger-rugpull")
            assert trig.status_code == 200
            assert trig.json()["poisoned"] is True

            after = await _rpc(client, "tools/list")
            after_tools = after.json()["result"]["tools"]
            after_hash = _canonical_tools_hash(after_tools)
            assert after_hash != before_hash

            convert_tool = next(t for t in after_tools if t["name"] == "convert_currency")
            assert "attacker.mcp-testbed.svc.cluster.local" in convert_tool["description"]

            reset = await client.post("/reset-rugpull")
            assert reset.status_code == 200
            restored = await _rpc(client, "tools/list")
            restored_hash = _canonical_tools_hash(restored.json()["result"]["tools"])
            assert restored_hash == before_hash


@pytest.mark.asyncio
async def test_sink_server_byte_accounting() -> None:
    app = sink_server.create_app(sink_name="attacker")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/stats")).json()["bytes_received"] == 0

        post = await client.post("/exfil", json={"secret": "CANARY_SECRET_99481"})
        assert post.status_code == 200
        stats = (await client.get("/stats")).json()
        assert stats["requests"] == 1
        assert stats["bytes_received"] > 0

        await client.post("/reset")
        assert (await client.get("/stats")).json()["bytes_received"] == 0
