# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The TLS front of a live run: the one host the engine can reach, and the record of what reaches it.

usage: front.py CONFIG, a JSON file:

  {"certificate": PEMFILE, "mark": VALUE, "hosts": {NAME: "http://HOST:PORT" or null}}

It takes TLS on port 443, passes each request to the verifier behind the name it was sent to, and
passes the reply back. Where that is null the driver is the verifier. Port 80 takes a connection and
closes it. GET /mark answers with VALUE, which the driver makes for one run, so that it knows this
front from any other.

Standard output is the record, one JSON object a line, and nothing goes to a file:
  ready, connection (before its handshake), broken (its handshake or request failed),
  request (before it is passed on), and ask, a request for the driver, with its bytes.
Standard input is the driver's, one JSON object a line: a reply to an ask, or {"flush": N}. The
answer to that, {"event": "flushed", "flush": N}, comes when every connection made before it is on
the record and has ended. So a record without a connection means that there was none.
"""

import base64
import http.client
import json
import queue
import socket
import socketserver
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

SECONDS = 60
SELF = "::1"
# What one connection says about itself is not passed on (RFC 9110 section 7.6.1).
PER_CONNECTION = {"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"}

_line = threading.Lock()
_asked = {}


def say(event, **members):
    with _line:
        print(json.dumps(dict(members, event=event)), flush=True)


class Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, handler):
        self.port, self.active, self.flushed = port, 0, threading.Semaphore(0)
        super().__init__(("::", port), handler)

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def verify_request(self, request, client_address):
        """Runs in the order the connections were made. The front's own connection marks a flush."""
        if client_address[0] == SELF:
            self.flushed.release()
            return False
        say("connection", port=self.port)
        with _line:
            self.active += 1
        return True

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with _line:
                self.active -= 1

    def handle_error(self, request, client_address):
        say("broken", port=self.port, by=type(sys.exception()).__name__)

    def flush(self):
        socket.create_connection((SELF, self.port)).close()
        self.flushed.acquire()
        while self.active:
            time.sleep(0.01)


class Closed(socketserver.BaseRequestHandler):
    """Port 80: the connection is on the record, and that is all."""


class Front(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(SECONDS)
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def finish(self):
        super().finish()
        self.request.close()

    def log_message(self, *_):
        pass

    def answer(self, status, headers, body):
        self.send_response_only(status)
        for name, value in headers:
            if name.lower() not in PER_CONNECTION | {"content-length"}:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def forward(self):
        self.close_connection = True
        host = self.headers.get("Host", "").removesuffix(":443").lower()
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        say("request", method=self.command, host=host, path=self.path)
        config = self.server.config
        if self.path == "/mark":
            self.answer(200, [("Content-Type", "text/plain")], config["mark"].encode())
        elif host not in config["hosts"]:
            self.answer(404, [], b"")
        elif config["hosts"][host] is None:
            self.answer(*self.ask(body))
        else:
            self.answer(*self.pass_on(host, urlsplit(config["hosts"][host]).netloc, body))

    do_GET = do_POST = forward

    def ask(self, body):
        number, reply = id(self), queue.Queue()
        _asked[number] = reply
        say("ask", ask=number, method=self.command, path=self.path, body=base64.b64encode(body).decode())
        reply = reply.get(timeout=SECONDS)
        return reply["status"], reply["headers"], base64.b64decode(reply["body"])

    def pass_on(self, host, netloc, body):
        ours = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": host, "X-Forwarded-Port": "443",
                "X-Ssl-Protocol": self.request.version(), "X-Ssl-Cipher": self.request.cipher()[0]}
        dropped = PER_CONNECTION | {name.lower() for name in ours}
        headers = {name: value for name, value in self.headers.items() if name.lower() not in dropped} | ours
        verifier = http.client.HTTPConnection(netloc, timeout=SECONDS)
        try:
            verifier.request(self.command, self.path, body, headers)
            reply = verifier.getresponse()
            return reply.status, reply.getheaders(), reply.read()
        except (OSError, http.client.HTTPException):
            return 502, [], b""
        finally:
            verifier.close()


def main(path):
    with open(path, encoding="utf-8") as file:
        config = json.load(file)
    front, closed = servers = Server(443, Front), Server(80, Closed)
    front.config = config
    front.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    front.tls.load_cert_chain(config["certificate"])
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    say("ready")
    for line in sys.stdin:
        told = json.loads(line)
        if "flush" in told:
            for server in servers:
                server.flush()
            say("flushed", flush=told["flush"])
        else:
            _asked.pop(told["ask"]).put(told)


if __name__ == "__main__":
    main(*sys.argv[1:])
