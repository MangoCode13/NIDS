"""Fixed wire conformance checks. Station A's diagnostic service only counts bytes."""
import socket
import socketserver
import struct
import time

PORT = 15020
GREETING = b"NIDS validation listener v1\n"


def receive(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise ConnectionError("Incomplete validation-service response")
        result.extend(chunk)
    return bytes(result)


class CountBytes(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(3)
        sock.sendall(GREETING)
        total = 0
        while total <= 64:
            chunk = sock.recv(65-total)
            if not chunk:
                sock.sendall(struct.pack(">H", total))
                return
            total += len(chunk)


class Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def probe(case):
    # One fixed read-only sample per choice. The destination must identify as the lab listener.
    if case not in {"length", "payload"}:
        raise ValueError(case)
    body = struct.pack(">HHHBBHH", 1, 0, 7 if case == "length" else 6, 1, 3, 0, 2)
    if case == "payload":
        body += b"LAB SAMPLE"
    reason = "invalid_fixed_request_length" if case=="length" else "unexpected_bytes_after_request"
    with socket.create_connection(("station-a", PORT), timeout=3) as sock:
        if receive(sock, len(GREETING)) != GREETING:
            raise RuntimeError("Unexpected diagnostic endpoint")
        stamp = time.time()
        sock.sendall(body)
        sock.shutdown(socket.SHUT_WR)
        size, = struct.unpack(">H", receive(sock, 2))
        if size != len(body):
            raise RuntimeError("Receiver byte count disagrees with transmitted sample")
        return dict(src=sock.getsockname()[0], port=sock.getsockname()[1], started=stamp,
                    target_port=PORT, bytes_received=size, note="V3R2::"+reason)


if __name__ == "__main__":
    with Listener(("0.0.0.0", PORT), CountBytes) as server:
        server.serve_forever()
