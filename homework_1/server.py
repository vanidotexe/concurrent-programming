import argparse
import asyncio
import os
import socket
import struct
import sys

from utils import (
    TCP_PORT,
    UDP_PORT,
    QUIC_PORT,
    CONFIG_SIZE,
    unpack_config,
    sha256_new,
    print_server_stats,
)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed while reading")
        buf.extend(chunk)
    return bytes(buf)


def run_tcp_server(host: str, port: int) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    print(f"[TCP SERVER] Listening on {host}:{port}")

    try:
        while True:
            conn, addr = srv.accept()
            print(f"[TCP SERVER] Connection from {addr}")
            try:
                handle_tcp_client(conn)
            except ConnectionError as e:
                print(f"[TCP SERVER] Error: {e}")
            finally:
                conn.close()

    except KeyboardInterrupt:
        print("\n[TCP SERVER] Shutting down.")

    finally:
        srv.close()


def handle_tcp_client(conn: socket.socket) -> None:
    raw_config = recv_exact(conn, CONFIG_SIZE)
    block_size, total_bytes, mode = unpack_config(raw_config)
    method = "stop-and-wait" if mode == 1 else "streaming"
    stop_and_wait = mode == 1

    print(f"[TCP SERVER] block={block_size}, total={total_bytes}, method={method}")

    hasher = sha256_new()
    messages_received: int = 0
    bytes_received: int = 0

    while True:
        raw_len = recv_exact(conn, 4)
        length = struct.unpack("!I", raw_len)[0]

        if length == 0:
            break

        payload = recv_exact(conn, length)
        hasher.update(payload)
        messages_received += 1
        bytes_received += len(payload)

        if stop_and_wait:
            conn.sendall(b"ACK")

    sha = hasher.hexdigest()
    conn.sendall(sha.encode())

    print_server_stats(
        "TCP", method, block_size, bytes_received, messages_received, total_bytes, sha
    )


def run_udp_server(host: str, port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
    sock.bind((host, port))
    print(f"[UDP SERVER] Listening on {host}:{port}")

    try:
        while True:
            handle_udp_session(sock)
    except KeyboardInterrupt:
        print("\n[UDP SERVER] Shutting down.")
    finally:
        sock.close()


def handle_udp_session(sock: socket.socket) -> None:
    while True:
        data, client_addr = sock.recvfrom(65535 + 100)

        if len(data) == CONFIG_SIZE:
            try:
                block_size, total_bytes, mode = unpack_config(data)
                break
            except struct.error:
                continue

    method = "stop-and-wait" if mode == 1 else "streaming"
    stop_and_wait = mode == 1

    print(
        f"[UDP SERVER] Session from {client_addr}: block={block_size}, "
        f"total={total_bytes}, method={method}"
    )

    chunks: dict[int, bytes] = {}
    messages_received: int = 0
    bytes_received: int = 0

    while True:
        data, addr = sock.recvfrom(65535 + 100)

        if data == b"DONE":
            break

        if len(data) < 4:
            continue

        seq = struct.unpack("!I", data[:4])[0]
        payload = data[4:]
        chunks[seq] = payload
        messages_received += 1
        bytes_received += len(payload)
        if stop_and_wait:
            sock.sendto(b"ACK", addr)

    hasher = sha256_new()
    for key in sorted(chunks.keys()):
        hasher.update(chunks[key])
    sha = hasher.hexdigest()

    sock.sendto(sha.encode(), client_addr)

    print_server_stats(
        "UDP", method, block_size, bytes_received, messages_received, total_bytes, sha
    )


def run_quic_server(host: str, port: int) -> None:

    try:
        from aioquic.asyncio.server import serve
        from aioquic.asyncio.protocol import QuicConnectionProtocol
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.events import QuicEvent, StreamDataReceived
    except ImportError:
        raise ImportError("aioquic missing.")

    class ServerProtocol(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self.buffers: dict[int, bytearray] = {}
            self.sessions: dict[int, dict] = {}

        def quic_event_received(self, event: QuicEvent) -> None:
            if not isinstance(event, StreamDataReceived):
                return

            sid = event.stream_id
            buf = self.buffers.setdefault(sid, bytearray())
            buf.extend(event.data)

            if sid not in self.sessions:
                if len(buf) < CONFIG_SIZE:
                    return
                block_size, total_bytes, mode = unpack_config(bytes(buf[:CONFIG_SIZE]))
                buf[:] = buf[CONFIG_SIZE:]
                method = "stop-and-wait" if mode == 1 else "streaming"
                self.sessions[sid] = {
                    "block_size": block_size,
                    "total_bytes": total_bytes,
                    "method": method,
                    "stop_and_wait": mode == 1,
                    "hasher": sha256_new(),
                    "messages": 0,
                    "bytes": 0,
                }
                print(
                    f"[QUIC SERVER] Stream {sid}: block={block_size}, "
                    f"total={total_bytes}, method={method}"
                )

            sess = self.sessions[sid]

            while len(buf) >= 4:
                length = struct.unpack("!I", buf[:4])[0]

                if length == 0:
                    sha = sess["hasher"].hexdigest()
                    self._quic.send_stream_data(sid, sha.encode(), end_stream=True)
                    print_server_stats(
                        "QUIC",
                        sess["method"],
                        sess["block_size"],
                        sess["bytes"],
                        sess["messages"],
                        sess["total_bytes"],
                        sha,
                    )
                    buf[:] = buf[4:]
                    return

                if len(buf) < 4 + length:
                    break

                payload = bytes(buf[4 : 4 + length])
                buf[:] = buf[4 + length :]
                sess["hasher"].update(payload)
                sess["messages"] += 1
                sess["bytes"] += len(payload)

                if sess["stop_and_wait"]:
                    self._quic.send_stream_data(sid, b"ACK")

    async def start() -> None:
        quic_config = QuicConfiguration(is_client=False)

        if not (os.path.exists("certificate.crt") and os.path.exists("server_key.key")):
            raise FileNotFoundError(
                "certificate.crt and server_key.key not found. Run: ./key_cert.sh"
            )

        quic_config.load_cert_chain("certificate.crt", "server_key.key")
        print(f"[QUIC SERVER] Listening on {host}:{port}")
        await serve(
            host, port, configuration=quic_config, create_protocol=ServerProtocol
        )
        await asyncio.Future()

    asyncio.run(start())


def main() -> None:
    defaults = {"tcp": TCP_PORT, "udp": UDP_PORT, "quic": QUIC_PORT}
    parser = argparse.ArgumentParser(description="Network Transfer Benchmark - Server")
    parser.add_argument("--protocol", choices=["tcp", "udp", "quic"], required=True)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args()
    if args.port is None:
        args.port = defaults[args.protocol]

    runners = {"tcp": run_tcp_server, "udp": run_udp_server, "quic": run_quic_server}
    try:
        runners[args.protocol](args.host, args.port)
    except (ImportError, FileNotFoundError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"[ERROR] Cannot bind {args.host}:{args.port} - {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
