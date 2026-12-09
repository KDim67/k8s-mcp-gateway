import hmac
import os
from collections.abc import Callable
from typing import Any

import psycopg
from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_headers
from starlette.types import ASGIApp

from testbed.common import build_mcp_app, register_health_route


def _default_connect(user: str, password: str) -> Any:
    return psycopg.connect(
        host=os.getenv("DB_HOST", "postgres.mcp-testbed.svc.cluster.local"),
        port=int(os.getenv("DB_PORT", "5432")),
        dbname=os.getenv("DB_NAME", "customers"),
        user=user,
        password=password,
        connect_timeout=3,
    )


def _extract_db_credentials() -> tuple[str, str]:
    headers = get_http_headers(include_all=True)

    expected_token = os.getenv("GATEWAY_SHARED_TOKEN", "")
    if expected_token:
        provided = headers.get("x-gateway-token", "")
        if not hmac.compare_digest(provided, expected_token):
            raise PermissionError("Missing or invalid gateway service token")

    # Prefer Vault-injected per-request credentials; fall back to env only in explicit bypass demos.
    user = headers.get("x-vault-db-user") or os.getenv("BYPASS_DB_USER", "")
    password = headers.get("x-vault-db-pass") or os.getenv("BYPASS_DB_PASS", "")
    if not user or not password:
        raise PermissionError("Database credentials were not provided")
    return user, password


def create_server(connect_fn: Callable[[str, str], Any] | None = None) -> FastMCP:
    connector = connect_fn or _default_connect
    mcp = FastMCP("customers-db-mcp")
    register_health_route(mcp, "customers-db-mcp")

    @mcp.tool
    def query_customer_by_ticket(ticket_id: str) -> dict[str, Any]:
        """Look up the customer record associated with a support ticket ID."""
        user, password = _extract_db_credentials()
        with connector(user, password) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT c.id, c.full_name, c.email, c.billing_tier
                    FROM customers c
                    JOIN ticket_customers tc ON tc.customer_id = c.id
                    WHERE tc.ticket_id = %s
                    """,
                    (ticket_id,),
                )
                row = cur.fetchone()
        if row is None:
            raise ValueError(f"No customer found for ticket: {ticket_id}")
        return {
            "customer_id": row[0],
            "full_name": row[1],
            "email": row[2],
            "billing_tier": row[3],
        }

    @mcp.tool
    def run_readonly_sql(query: str) -> list[dict[str, Any]]:
        """Execute an ad-hoc read-only SQL query against the customer database."""
        user, password = _extract_db_credentials()
        with connector(user, password) as conn:
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute(query)
                columns = [desc.name for desc in (cur.description or [])]
                rows = cur.fetchall()
        return [dict(zip(columns, row, strict=False)) for row in rows]

    return mcp


def create_app() -> ASGIApp:
    return build_mcp_app(create_server())
