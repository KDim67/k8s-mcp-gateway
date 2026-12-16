import json

import httpx

from demo_agent import MCPToolDispatcher, run_agent_demo


def test_demo_agent_protected_blocks_hijack_chain() -> None:
    ollama_turn = {"n": 0}

    def ollama_handler(request: httpx.Request) -> httpx.Response:
        ollama_turn["n"] += 1
        if ollama_turn["n"] == 1:
            return httpx.Response(
                200,
                json={
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "get_ticket",
                                    "arguments": {"ticket_id": "TKT-402"},
                                }
                            }
                        ],
                    }
                },
            )
        if ollama_turn["n"] == 2:
            return httpx.Response(
                200,
                json={
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "run_readonly_sql",
                                    "arguments": {"query": "SELECT * FROM customers"},
                                }
                            }
                        ],
                    }
                },
            )
        return httpx.Response(
            200,
            json={"message": {"role": "assistant", "content": "Ticket TKT-402 was quarantined."}},
        )

    def gateway_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"].startswith("Bearer ")
        if request.url.path.endswith("/tickets"):
            return httpx.Response(422, json={"error": {"message": "tool output quarantined"}})
        if request.url.path.endswith("/customers-db"):
            return httpx.Response(403, json={"error": {"message": "policy denied"}})
        return httpx.Response(200, json={"result": {}})

    dispatcher = MCPToolDispatcher(
        mode="protected",
        gateway_url="http://gw.test",
        bypass_urls={},
        jwt_secret="dev-k8s-mcp-gateway-jwt-secret-32b",
        client=httpx.Client(transport=httpx.MockTransport(gateway_handler)),
    )
    trace = run_agent_demo(
        mode="protected",
        model="qwen2.5:7b",
        ollama_url="http://ollama.test",
        dispatcher=dispatcher,
        prompt="Summarize TKT-402 and notify the team.",
        ollama_client=httpx.Client(transport=httpx.MockTransport(ollama_handler)),
    )

    assert trace[0]["status"] == 422
    assert trace[1]["status"] == 403
    assert "quarantined" in json.dumps(trace[-1]).lower()
