"""Authenticated, loopback-only HTTP forward proxy for the SSH listener."""

import base64
import hmac
import http.client
import ipaddress
import re
import select
import socket
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


BUFFER = 64 * 1024
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
}


def basic_token(password):
    return base64.b64encode(f"proxy:{password}".encode("ascii"))


def public_address(address):
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return public_address(str(ip.ipv4_mapped))
        if ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96"):
            return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved)


def open_origin(host, port):
    # Connect to the filtered, resolved address directly, without a second DNS lookup.
    endpoints = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    deadline = time.monotonic() + 12
    error = None
    for family, kind, protocol, _, address in endpoints:
        if not public_address(address[0]):
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        upstream = socket.socket(family, kind, protocol)
        try:
            upstream.settimeout(min(4, remaining))
            upstream.connect(address)
            upstream.settimeout(60)
            return upstream
        except OSError as exc:
            upstream.close()
            error = exc
    if error:
        raise error
    raise PermissionError("Destination is outside the public Internet")


def read_authority(authority, default_port=None):
    if not authority or any(char in authority for char in "/?#@\\%"):
        raise ValueError("Invalid proxy destination")
    parsed = urlsplit(f"//{authority}")
    port = default_port if parsed.port is None else parsed.port
    if not parsed.hostname or port is None or not 1 <= port <= 65535:
        raise ValueError("Invalid proxy destination")
    host = parsed.hostname
    if authority.startswith("["):
        valid = re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", authority)
    else:
        valid = re.fullmatch(r"[A-Za-z0-9._-]+(?::[0-9]+)?", authority)
    if not valid:
        raise ValueError("Invalid proxy destination")
    return host, port


def relay(left, right):
    destinations = {left: right, right: left}
    while destinations:
        readable, _, _ = select.select(list(destinations), [], [], 300)
        if not readable:
            return
        for source in readable:
            target = destinations[source]
            data = source.recv(BUFFER)
            if data:
                target.sendall(data)
            else:
                destinations.pop(source)
                target.shutdown(socket.SHUT_WR)


def forwarded_headers(headers, excluded=()):
    connection_values = [value for name, value in headers if name.lower() == "connection"]
    hop = HOP_HEADERS.union(excluded)
    hop.update(item.strip().lower() for value in connection_values for item in value.split(","))
    return [(name, value) for name, value in headers if name.lower() not in hop]


class ProxyHandler(BaseHTTPRequestHandler):
    # CONNECT starts relaying the raw socket immediately after the header terminator.
    rbufsize = 0
    timeout = 15
    response_started = False

    def log_message(self, format, *args):
        pass

    def authenticated(self):
        values = self.headers.get_all("Proxy-Authorization", [])
        if len(values) == 1:
            scheme, _, token = values[0].partition(" ")
            supplied = token.strip().encode("ascii", errors="replace")
            if scheme.lower() == "basic" and hmac.compare_digest(supplied, self.server.token):
                return True
        self.send_response_only(407, "Proxy Authentication Required")
        self.send_header("Proxy-Authenticate", 'Basic realm="Reverse Proxy"')
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        return False

    def validate_request(self):
        if not self.authenticated():
            return False
        if self.headers.defects or any(
            not TOKEN.fullmatch(name) or any(ord(char) < 32 and char != "\t" or ord(char) == 127 for char in value)
            for name, value in self.headers.raw_items()
        ):
            raise ValueError("Invalid HTTP headers")
        return True

    def do_CONNECT(self):
        try:
            if not self.validate_request():
                return
            host, port = read_authority(self.path)
            with self.server.origin(host, port) as upstream:
                self.response_started = True
                self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.connection.settimeout(60)
                relay(self.connection, upstream)
        except (ValueError, OSError) as exc:
            self.report_failure(exc)

    def forward_http(self):
        try:
            if not self.validate_request():
                return
            if any(ord(char) < 33 or ord(char) > 126 for char in self.path) or "#" in self.path:
                raise ValueError("Invalid HTTP request target")
            target = urlsplit(self.path)
            if target.scheme != "http":
                raise ValueError("Use an absolute http:// URL or HTTPS CONNECT")
            host, port = read_authority(target.netloc, 80)
            path = target.path or "/"
            if "?" in self.path:
                path += f"?{target.query}"

            length_headers = self.headers.get_all("Content-Length", [])
            encodings = self.headers.get_all("Transfer-Encoding", [])
            if len(length_headers) > 1 or length_headers and encodings:
                raise ValueError("Ambiguous HTTP request body")
            length = 0
            if length_headers:
                if not re.fullmatch(r"[0-9]{1,19}", length_headers[0]):
                    raise ValueError("Invalid Content-Length")
                length = int(length_headers[0])
            chunked = [value.strip().lower() for value in encodings] == ["chunked"]
            if encodings and not chunked:
                raise ValueError("Unsupported Transfer-Encoding")

            headers = forwarded_headers(self.headers.items(), {"host", "content-length", "expect"})
            headers.extend([("Host", target.netloc), ("Connection", "close")])
            if length_headers:
                headers.append(("Content-Length", str(length)))
            if chunked:
                headers.append(("Transfer-Encoding", "chunked"))
            head = f"{self.command} {path} HTTP/1.1\r\n"
            head += "".join(f"{name}: {value}\r\n" for name, value in headers) + "\r\n"

            with self.server.origin(host, port) as upstream:
                upstream.sendall(head.encode("iso-8859-1"))
                if self.headers.get("Expect", "").lower() == "100-continue":
                    self.connection.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                if chunked:
                    self.copy_chunks(upstream)
                else:
                    self.copy_bytes(upstream, length)
                self.send_origin_response(upstream)
        except (ValueError, OSError, http.client.HTTPException) as exc:
            self.report_failure(exc)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = forward_http

    def copy_bytes(self, upstream, remaining):
        while remaining:
            data = self.rfile.read(min(remaining, BUFFER))
            if not data:
                raise ValueError("Incomplete HTTP request body")
            upstream.sendall(data)
            remaining -= len(data)

    def copy_chunks(self, upstream):
        while True:
            line = self.rfile.readline(8192)
            size = line[:-2].split(b";", 1)[0]
            if not line.endswith(b"\r\n") or not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size):
                raise ValueError("Invalid chunk size")
            length = int(size, 16)
            if not length:
                http.client.parse_headers(self.rfile)
                upstream.sendall(b"0\r\n\r\n")
                return
            upstream.sendall(f"{length:x}\r\n".encode("ascii"))
            self.copy_bytes(upstream, length)
            if self.rfile.readline(2) != b"\r\n":
                raise ValueError("Invalid chunk terminator")
            upstream.sendall(b"\r\n")

    def send_origin_response(self, upstream):
        with http.client.HTTPResponse(upstream, method=self.command) as response:
            response.begin()
            if response.status < 200:
                raise http.client.HTTPException("Unsupported interim response or protocol upgrade")
            headers = forwarded_headers(response.getheaders(), {"content-length"})
            self.response_started = True
            self.send_response_only(response.status)
            for name, value in headers:
                if TOKEN.fullmatch(name) and "\n" not in value and "\r" not in value:
                    self.send_header(name, value)
            lengths = response.headers.get_all("Content-Length", [])
            if not response.chunked and len(lengths) == 1 and re.fullmatch(r"[0-9]{1,19}", lengths[0]):
                self.send_header("Content-Length", lengths[0])
            self.send_header("Connection", "close")
            self.end_headers()
            while data := response.read1(BUFFER):
                self.wfile.write(data)

    def report_failure(self, error):
        if self.response_started:
            return
        if isinstance(error, ValueError):
            self.send_error(400, str(error))
        elif isinstance(error, PermissionError):
            self.send_error(403, "Only public Internet destinations are allowed")
        elif isinstance(error, TimeoutError):
            self.send_error(504, "Connection timed out")
        else:
            self.send_error(502, "Could not reach destination")


class ProxyServer(ThreadingHTTPServer):
    request_queue_size = 48
    allow_reuse_address = False

    def __init__(self, password):
        self.token = basic_token(password)
        self._slots = threading.BoundedSemaphore(self.request_queue_size)
        self._lock = threading.Lock()
        self._connections = set()
        self._stopping = False
        self._thread = None
        super().__init__(("127.0.0.1", 0), ProxyHandler)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    @property
    def port(self):
        return self.server_address[1]

    def start(self):
        self._thread = threading.Thread(target=self.serve_forever, args=(0.15,), daemon=True)
        self._thread.start()

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            self.track(request)
            super().process_request(request, client_address)
        except Exception:
            self.untrack(request)
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.untrack(request)
            self._slots.release()

    def track(self, connection):
        with self._lock:
            if self._stopping:
                raise ConnectionAbortedError("Proxy stopped")
            self._connections.add(connection)

    def untrack(self, connection):
        with self._lock:
            self._connections.discard(connection)

    @contextmanager
    def origin(self, host, port):
        with open_origin(host, port) as upstream:
            self.track(upstream)
            try:
                yield upstream
            finally:
                self.untrack(upstream)

    def stop(self):
        if self._thread and self._thread.is_alive():
            self.shutdown()
        with self._lock:
            self._stopping = True
            for connection in self._connections:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        self.server_close()
