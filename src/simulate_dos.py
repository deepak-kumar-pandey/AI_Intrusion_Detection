import argparse
import socket
import time


def simulate_udp_flood(target_ip: str, target_port: int, count: int, src_port: int, delay: float):
    print("=" * 55)
    print("   SIMULATING LOCAL DoS UDP FLOOD ATTACK")
    print("=" * 55)
    print(f"Target: {target_ip}:{target_port} | Packets: {count} | Src Port: {src_port}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", src_port))

    payload = b"ATTACK_SIMULATION" * 20
    print(f"Sending {count:,} UDP packets to authorized test target...")

    sent = 0
    try:
        for _ in range(count):
            sock.sendto(payload, (target_ip, target_port))
            sent += 1
            if delay > 0:
                time.sleep(delay)
    except KeyboardInterrupt:
        print("\nSimulation interrupted by user.")
    finally:
        sock.close()
        print(f"\nUDP flood simulation complete ({sent:,} packets sent).")


def simulate_port_scan(target_ip: str, start_port: int, port_count: int, delay: float):
    print("=" * 55)
    print("   SIMULATING LOCAL PORT SCAN")
    print("=" * 55)
    print(f"Target: {target_ip} | Ports: {start_port}..{start_port + port_count - 1}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    try:
        for port in range(start_port, start_port + port_count):
            sock.sendto(b"SCAN", (target_ip, port))
            sent += 1
            if delay > 0:
                time.sleep(delay)
    except KeyboardInterrupt:
        print("\nSimulation interrupted by user.")
    finally:
        sock.close()
        print(f"\nPort scan simulation complete ({sent:,} probes sent).")


def main():
    parser = argparse.ArgumentParser(
        description="Safe traffic simulator for testing live_detector.py."
    )
    parser.add_argument(
        "--mode",
        choices=["udp-flood", "port-scan"],
        default="udp-flood",
        help="Attack simulation mode (default: udp-flood).",
    )
    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Authorized target IP address (default: 127.0.0.1 loopback).",
    )
    parser.add_argument("--port", type=int, default=8080, help="Target/start UDP port (default: 8080).")
    parser.add_argument("--count", type=int, default=5000, help="Packet count for udp-flood mode.")
    parser.add_argument("--ports", type=int, default=30, help="Number of ports for port-scan mode.")
    parser.add_argument(
        "--src-port",
        type=int,
        default=44444,
        help="Local UDP source port for udp-flood mode.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0001,
        help="Delay in seconds between packets (default: 0.0001).",
    )
    args = parser.parse_args()

    if args.mode == "udp-flood":
        simulate_udp_flood(args.target, args.port, args.count, args.src_port, args.delay)
    else:
        simulate_port_scan(args.target, args.port, args.ports, max(args.delay, 0.02))


if __name__ == "__main__":
    main()
