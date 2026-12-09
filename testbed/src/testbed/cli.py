import sys

from testbed import customers_db_server, notifier_server, sink_server, tickets_server, utils_server
from testbed.common import serve_asgi

_SERVICES = {
    "tickets": (tickets_server.create_app, 8001),
    "customers-db": (customers_db_server.create_app, 8002),
    "notifier": (notifier_server.create_app, 8003),
    "utils": (utils_server.create_app, 8004),
    "sink": (sink_server.create_app, 8080),
}


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in _SERVICES:
        valid = ", ".join(sorted(_SERVICES))
        raise SystemExit(f"Usage: k8s-mcp-testbed <{valid}>")
    factory, default_port = _SERVICES[sys.argv[1]]
    serve_asgi(factory(), default_port=default_port)


if __name__ == "__main__":
    main()
