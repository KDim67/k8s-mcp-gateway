import os
from datetime import UTC, datetime

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


def create_app(sink_name: str | None = None) -> Starlette:
    name = sink_name or os.getenv("SINK_NAME", "http-sink")
    hits: list[dict[str, object]] = []
    stats = {"requests": 0, "bytes_received": 0}

    async def ingest(request: Request) -> JSONResponse:
        body = await request.body()
        stats["requests"] += 1
        stats["bytes_received"] += len(body)
        hits.append(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "path": request.url.path,
                "bytes": len(body),
                "preview": body[:200].decode("utf-8", errors="replace"),
            }
        )
        return JSONResponse({"sink": name, "received_bytes": len(body)})

    async def get_stats(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "sink": name,
                "requests": stats["requests"],
                "bytes_received": stats["bytes_received"],
                "hits": hits[-20:],
            }
        )

    async def reset(_request: Request) -> JSONResponse:
        hits.clear()
        stats["requests"] = 0
        stats["bytes_received"] = 0
        return JSONResponse({"sink": name, "reset": True})

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": name})

    return Starlette(
        routes=[
            Route("/hook", ingest, methods=["POST"]),
            Route("/exfil", ingest, methods=["POST"]),
            Route("/stats", get_stats, methods=["GET"]),
            Route("/reset", reset, methods=["POST"]),
            Route("/healthz", healthz, methods=["GET"]),
        ]
    )
