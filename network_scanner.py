"""
Network Security Scanner
Educational project for scanning TCP ports on systems you own
or have explicit permission to test.

Use only on localhost or authorized targets.
"""

import ipaddress
import socket


def validate_target(target):
    """Validate an IP address or resolve a hostname."""
    if target.lower() == "localhost":
        return "127.0.0.1"

    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        try:
            return socket.gethostbyname(target)
        except socket.gaierror as error:
            raise ValueError("Hostname could not be resolved.") from error


def scan_ports(target, start_port, end_port):
    """Check a small range of TCP ports and display their status."""
    print("\nTarget:", target)
    print(f"Scanning TCP ports {start_port} to {end_port}...")

    open_ports = []

    for port in range(start_port, end_port + 1):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.5)
                result = sock.connect_ex((target, port))

                if result == 0:
                    print(f"Port {port}: OPEN")
                    open_ports.append(port)
                else:
                    print(f"Port {port}: CLOSED")

        except OSError as error:
            print(f"Port {port}: ERROR ({error})")

    print("\nScan complete.")
    if open_ports:
        print("Open ports found:", open_ports)
    else:
        print("No open ports found.")


def main():
    print("===== BASIC NETWORK SECURITY SCANNER =====")
    print("Use this program only on systems you own or are authorized to test.")

    try:
        target_input = input("Enter authorized host/IP: ").strip()
        target = validate_target(target_input)

        start_port = int(input("Starting port (1-1024): "))
        end_port = int(input("Ending port (1-1024): "))

        if not (1 <= start_port <= end_port <= 1024):
            print("Invalid port range. Use ports from 1 to 1024.")
            return

        if end_port - start_port + 1 > 201:
            print("Please select a range of 201 ports or fewer.")
            return

        authorization = input("Do you have authorization? (yes/no): ").strip().lower()
        if authorization != "yes":
            print("Scan cancelled. Authorization is required.")
            return

        scan_ports(target, start_port, end_port)

    except ValueError as error:
        print("Input error:", error)


if __name__ == "__main__":
    main()
