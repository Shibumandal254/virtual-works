"""Check whether one TCP port is accepting connections on a host."""

import argparse
import socket


def check_port(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=3):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except socket.timeout:
        return "unknown"


def valid_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc

    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Check one TCP port on a system you are authorized to test."
    )
    parser.add_argument("port", type=valid_port, help="TCP port number to check")
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="hostname or IP address (default: 127.0.0.1)",
    )
    args = parser.parse_args()

    try:
        status = check_port(args.host, args.port)
        if status == "unknown":
            print(f"Could not determine status: connection to {args.host} timed out.")
        else:
            print(f"TCP port {args.port} on {args.host} is {status}.")
    except OSError as exc:
        print(f"Could not check {args.host}:{args.port}: {exc}")


if __name__ == "__main__":
    main()
