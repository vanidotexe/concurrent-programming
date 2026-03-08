import argparse
import subprocess
import sys
import time
from utils import DATA_AMOUNTS

BLOCK_SIZES_ORDERED: list[int] = [65000, 32500, 20000, 10000, 1000]


def run_test(
    protocol: str, size: str, block: int, method: str, host: str = "127.0.0.1"
) -> None:
    label = f"{protocol.upper()} | {size} | block={block} | {method}"
    print(f"\n{'#' * 45}")
    print(f"# {label}")
    print(f"{'#' * 45}", flush=True)

    server = subprocess.Popen(
        [sys.executable, "-u", "server.py", "--protocol", protocol, "--host", host]
    )
    time.sleep(1)

    try:
        subprocess.run(
            [
                sys.executable,
                "-u",
                "client.py",
                "--protocol",
                protocol,
                "--host",
                host,
                "--size",
                size,
                "--block",
                str(block),
                "--method",
                method,
            ]
        )

    except KeyboardInterrupt:
        print(f"\n[SKIPPED] {label}", flush=True)
    finally:
        server.terminate()
        server.wait(timeout=10)


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark runner")
    parser.add_argument(
        "--protocols",
        nargs="+",
        default=["tcp", "udp", "quic"],
        choices=["tcp", "udp", "quic"],
    )
    parser.add_argument(
        "--sizes",
        nargs="+",
        default=list(DATA_AMOUNTS.keys()),
        choices=list(DATA_AMOUNTS.keys()),
    )
    parser.add_argument("--blocks", nargs="+", type=int, default=BLOCK_SIZES_ORDERED)
    args = parser.parse_args()

    methods: dict[str, list[str]] = {
        "tcp": ["streaming"],
        "udp": ["streaming", "stop-and-wait"],
        "quic": ["streaming", "stop-and-wait"],
    }

    total = sum(
        len(args.sizes) * len(args.blocks) * len(methods[p]) for p in args.protocols
    )
    print(f"Running {total} benchmark(s)...\n")

    for protocol in args.protocols:
        for size in args.sizes:
            for block in args.blocks:
                for method in methods[protocol]:
                    run_test(protocol, size, block, method)

    print("\n\nAll benchmarks complete.")


if __name__ == "__main__":
    main()
