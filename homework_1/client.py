import argparse
import asyncio
import socket
import ssl
import struct
import sys
import time

from utils import (
    TCP_PORT,
    UDP_PORT,
    QUIC_PORT,
    DATA_AMOUNTS,
    pack_config,
    generate_data,
    sha256_hash,
    print_client_stats,
)


def send_tcp(host: str, port: int, data: bytes, block_size: int, method: str) -> None:
    total_bytes = len(data)
    mode = 1 if method == "stop-and-wait" else 0
    stop_and_wait = mode == 1
    client_hash = sha256_hash(data)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((host, port))
    except ConnectionRefusedError:
        raise ConnectionError(f"Cannot connect to TCP server at {host}:{port}")

    sock.sendall(pack_config(block_size, total_bytes, mode))

    messages_sent: int = 0
    offset: int = 0

    start = time.perf_counter()
    while offset < total_bytes:
        chunk = data[offset : offset + block_size]
        sock.sendall(struct.pack("!I", len(chunk)) + chunk)
        messages_sent += 1
        offset += len(chunk)
        if stop_and_wait:
            ack = sock.recv(3)
            if ack != b"ACK":
                raise ConnectionError(f"Expected ACK, got {ack!r}")

    sock.sendall(struct.pack("!I", 0))
    elapsed = time.perf_counter() - start

    server_hash = sock.recv(128).decode()
    sock.close()

    print_client_stats(
        "TCP",
        method,
        block_size,
        total_bytes,
        messages_sent,
        elapsed,
        client_hash,
        server_hash,
    )


def send_udp(host: str, port: int, data: bytes, block_size: int, method: str) -> None:
    total_bytes = len(data)
    mode = 1 if method == "stop-and-wait" else 0
    stop_and_wait = mode == 1
    client_hash = sha256_hash(data)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    addr = (host, port)

    sock.sendto(pack_config(block_size, total_bytes, mode), addr)

    messages_sent: int = 0
    offset: int = 0
    seq: int = 0

    if stop_and_wait:
        sock.settimeout(2.0)

    start = time.perf_counter()
    while offset < total_bytes:
        chunk = data[offset : offset + block_size]
        packet = struct.pack("!I", seq) + chunk
        sock.sendto(packet, addr)
        messages_sent += 1
        offset += len(chunk)
        seq += 1

        if stop_and_wait:
            try:
                sock.recvfrom(64)
            except socket.timeout:
                offset -= len(chunk)
                seq -= 1
                messages_sent -= 1
                continue

    sock.sendto(b"DONE", addr)
    elapsed = time.perf_counter() - start

    sock.settimeout(5.0)
    try:
        response, _ = sock.recvfrom(256)
        server_hash = response.decode()
    except socket.timeout:
        server_hash = "<no response>"
    sock.close()

    print_client_stats(
        "UDP",
        method,
        block_size,
        total_bytes,
        messages_sent,
        elapsed,
        client_hash,
        server_hash,
    )


def send_quic(host: str, port: int, data: bytes, block_size: int, method: str) -> None:
    try:
        from aioquic.asyncio.client import connect
        from aioquic.asyncio.protocol import QuicConnectionProtocol
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.events import QuicEvent, StreamDataReceived
    except ImportError:
        raise ImportError("aioquic missing.")

    total_bytes = len(data)
    mode = 1 if method == "stop-and-wait" else 0
    stop_and_wait = mode == 1
    client_hash = sha256_hash(data)

    response = bytearray()
    ack_event = asyncio.Event()
    done_event = asyncio.Event()

    class ClientProtocol(QuicConnectionProtocol):
        def quic_event_received(self, event: QuicEvent) -> None:
            if isinstance(event, StreamDataReceived):
                if event.data == b"ACK":
                    ack_event.set()
                else:
                    response.extend(event.data)
                if event.end_stream:
                    done_event.set()

    async def run_transfer() -> None:
        quic_config = QuicConfiguration(is_client=True)
        quic_config.verify_mode = ssl.CERT_NONE

        async with connect(
            host, port, configuration=quic_config, create_protocol=ClientProtocol
        ) as protocol:
            stream_id = protocol._quic.get_next_available_stream_id()

            protocol._quic.send_stream_data(
                stream_id, pack_config(block_size, total_bytes, mode)
            )
            protocol.transmit()

            messages_sent = 0
            offset = 0
            start = time.perf_counter()

            while offset < total_bytes:
                chunk = data[offset : offset + block_size]
                msg = struct.pack("!I", len(chunk)) + chunk
                protocol._quic.send_stream_data(stream_id, msg)
                messages_sent += 1
                offset += len(chunk)

                if stop_and_wait:
                    protocol.transmit()
                    ack_event.clear()
                    await asyncio.wait_for(ack_event.wait(), timeout=5.0)
                elif messages_sent % 100 == 0:
                    protocol.transmit()

            protocol._quic.send_stream_data(
                stream_id, struct.pack("!I", 0), end_stream=True
            )
            protocol.transmit()

            elapsed = time.perf_counter() - start

            await asyncio.wait_for(done_event.wait(), timeout=180.0)
            server_hash = response.decode()

        print_client_stats(
            "QUIC",
            method,
            block_size,
            total_bytes,
            messages_sent,
            elapsed,
            client_hash,
            server_hash,
        )

    asyncio.run(run_transfer())


def main() -> None:
    defaults = {"tcp": TCP_PORT, "udp": UDP_PORT, "quic": QUIC_PORT}
    parser = argparse.ArgumentParser(description="Network Transfer Benchmark - Client")
    parser.add_argument("--protocol", choices=["tcp", "udp", "quic"], required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--size", choices=list(DATA_AMOUNTS.keys()), required=True)
    parser.add_argument(
        "--block", type=int, required=True, help="Block size in bytes (1-65535)"
    )
    parser.add_argument(
        "--method", choices=["streaming", "stop-and-wait"], required=True
    )
    args = parser.parse_args()

    if not 1 <= args.block <= 65000:
        parser.error(f"Block size must be 1-65000, got {args.block}")
    if args.port is None:
        args.port = defaults[args.protocol]

    total_bytes: int = DATA_AMOUNTS[args.size]
    print(f"[CLIENT] Generating {args.size} of data...")
    data: bytes = generate_data(total_bytes)
    print(
        f"[CLIENT] Starting {args.protocol.upper()} {args.method} "
        f"transfer (block={args.block})..."
    )

    senders = {"tcp": send_tcp, "udp": send_udp, "quic": send_quic}
    try:
        senders[args.protocol](args.host, args.port, data, args.block, args.method)
    except Exception as e:
        print(f"[ERROR] {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
