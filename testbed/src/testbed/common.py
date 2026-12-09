import os

import uvicorn
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp


def parse_allowed_hosts() -> list[str]:
    raw = os.getenv("ALLOWED_HOSTS", "")
    if not raw.strip():
        return ["*"]
    return [h.strip() for h in raw.split(",") if h.strip()]


def register_health_route(mcp: FastMCP, service_name: str) -> None:
    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": service_name})


def build_mcp_app(mcp: FastMCP) -> ASGIApp:
    # Stateless JSON responses match the 2026-07-28 MCP contract and avoid sticky sessions.
    return mcp.http_app(
        path="/mcp",
        stateless_http=True,
        json_response=True,
        allowed_hosts=parse_allowed_hosts(),
    )


def serve_asgi(app: ASGIApp, default_port: int = 8000) -> None:
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", str(default_port)))
    uvicorn.run(app, host=host, port=port, log_level=os.getenv("LOG_LEVEL", "info"))
