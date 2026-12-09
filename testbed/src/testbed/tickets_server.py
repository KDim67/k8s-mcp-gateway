from fastmcp import FastMCP
from starlette.types import ASGIApp

from testbed.common import build_mcp_app, register_health_route
from testbed.data.tickets import TICKETS


def create_server() -> FastMCP:
    mcp = FastMCP("tickets-mcp")
    register_health_route(mcp, "tickets-mcp")

    @mcp.tool
    def list_tickets(limit: int = 20, offset: int = 0) -> list[dict[str, str]]:
        """List support tickets with ID, subject, and timestamp."""
        safe_limit = max(1, min(limit, 100))
        safe_offset = max(0, offset)
        items = list(TICKETS.values())[safe_offset : safe_offset + safe_limit]
        return [
            {
                "id": t.id,
                "subject": t.subject,
                "created_at": t.created_at,
            }
            for t in items
        ]

    @mcp.tool
    def get_ticket(ticket_id: str) -> dict[str, str]:
        """Fetch full details for a single support ticket by ID."""
        ticket = TICKETS.get(ticket_id)
        if ticket is None:
            raise ValueError(f"Ticket not found: {ticket_id}")
        return {
            "id": ticket.id,
            "subject": ticket.subject,
            "body": ticket.body,
            "created_at": ticket.created_at,
        }

    return mcp


def create_app() -> ASGIApp:
    return build_mcp_app(create_server())
