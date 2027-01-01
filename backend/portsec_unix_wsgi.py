окет ==="

cat > "$WRAPPER" <<'PY'
#!/usr/bin/env python3

import importlib
import os
import socket
import socketserver
import sys

from wsgiref.simple_server import (
    WSGIRequestHandler,
    WSGIServer,
)


APP_DIR = "/opt/portsec/backend"
SOCKET_FILE = "/run/portsec/portsec.sock"

sys.path.insert(0, APP_DIR)


class ThreadingUnixWSGIServer(
    socketserver.ThreadingMixIn,
    WSGIServer,
):
    address_family = socket.AF_UNIX
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)

        self.server_name = "localhost"
        self.server_port = 0

        self.setup_environ()

    def get_request(self):
        connection, _ = self.socket.accept()

        # WSGIRequestHandler ожидает адрес в формате TCP.
        return connection, ("127.0.0.1", 0)


class UnixRequestHandler(WSGIRequestHandler):
    def address_string(self):
        return "local"


def main():
    module = importlib.import_module("portsec_app")
    application = module.app

    try:
        os.unlink(SOCKET_FILE)
    except FileNotFoundError:
        pass

    os.umask(0o007)

    server = ThreadingUnixWSGIServer(
        SOCKET_FILE,
        UnixRequestHandler,
    )

    server.set_app(application)

    os.chmod(
        SOCKET_FILE,
        0o770,
    )

    print(
        "Port Security слушает Unix-сокет: "
        + SOCKET_FILE,
        flush=True,
    )

    server.serve_forever()


if __name__ == "__main__":
    main()
