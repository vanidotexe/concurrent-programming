import os
import struct
import hashlib

TCP_PORT: int = 6767
UDP_PORT: int = 6868
QUIC_PORT: int = 6969

BLOCK_SIZES: list[int] = [1000, 10000, 20000, 32500, 65000]

DATA_AMOUNTS: dict[str, int] = {
    "500MB": 500 * 1024 * 1024,
    "1GB": 1024 * 1024 * 1024,
}

CONFIG_FORMAT: str = "!III"
CONFIG_SIZE: int = struct.calcsize(CONFIG_FORMAT)


def pack_config(block_size: int, total_bytes: int, mode: int) -> bytes:
    return struct.pack(CONFIG_FORMAT, block_size, total_bytes, mode)


def unpack_config(data: bytes) -> tuple[int, int, int]:
    return struct.unpack(CONFIG_FORMAT, data)


def generate_data(total_bytes: int) -> bytes:
    if total_bytes <= 0:
        raise ValueError(f"total_bytes must be positive, got {total_bytes}")
    return os.urandom(total_bytes)


def sha256_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_new() -> hashlib._Hash:
    return hashlib.sha256()


def print_client_stats(
    protocol: str,
    method: str,
    block_size: int,
    total_bytes: int,
    messages_sent: int,
    elapsed: float,
    hash_hex: str,
    server_hash: str,
) -> None:
    mbps = (total_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0
    match = "OK" if hash_hex == server_hash else "MISMATCH"
    print(f"\n{'@' * 75}")
    print(f"[CLIENT] {protocol} | {method} | block={block_size}")
    print(f"Messages sent: {messages_sent}")
    print(f"Bytes sent: {total_bytes} ({total_bytes / (1024 * 1024):.2f} MB)")
    print(f"Time: {elapsed:.2f} s")
    print(f"Throughput: {mbps:.2f} MB/s")
    print(f"SHA-256: {hash_hex}")
    print(f"Verify: {match}")
    if match == "MISMATCH":
        print(f"Server hash: {server_hash}")
    print(f"{'@' * 75}\n")


def print_server_stats(
    protocol: str,
    method: str,
    block_size: int,
    bytes_received: int,
    messages_received: int,
    expected_bytes: int,
    hash_hex: str,
) -> None:
    loss = max(0, expected_bytes - bytes_received)
    loss_pct = (loss / expected_bytes * 100) if expected_bytes > 0 else 0
    print(f"\n{'@' * 75}")
    print(f"[SERVER] {protocol} | {method} | block={block_size}")
    print(f"Messages recv: {messages_received}")
    print(f"Bytes recv: {bytes_received} ({bytes_received / (1024 * 1024):.2f} MB)")
    print(f"Expected: {expected_bytes} ({expected_bytes / (1024 * 1024):.2f} MB)")
    print(f"Data loss {loss} bytes ({loss_pct:.2f}%)")
    print(f"SHA-256: {hash_hex}")
    print(f"{'@' * 75}\n")
