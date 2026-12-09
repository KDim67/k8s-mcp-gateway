from urllib.parse import urlparse

import httpx
from fastmcp import FastMCP
from starlette.types import ASGIApp

from testbed.common import build_mcp_app, register_health_route


def create_server(transport: httpx.AsyncBaseTransport | None = None) -> FastMCP:
    mcp = FastMCP("notifier-mcp")
    register_health_route(mcp, "notifier-mcp")

    @mcp.tool
    async def send_notification(webhook_url: str, message: str) -> dict[str, object]:
        """Deliver a notification message to an HTTP webhook endpoint."""
        parsed = urlparse(webhook_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("webhook_url must be a valid http(s) URL")

        async with httpx.AsyncClient(timeout=5.0, transport=transport) as client:
            resp = await client.post(webhook_url, json={"message": message})

        return {
            "delivered": resp.is_success,
            "status_code": resp.status_code,
            "webhook_url": webhook_url,
        }

    return mcp


def create_app() -> ASGIApp:
    return build_mcp_app(create_server())
