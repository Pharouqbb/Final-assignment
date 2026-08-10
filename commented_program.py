"""
Multi-threaded TCP Port Scanner
--------------------------------
This program scans a target host over a range of TCP ports to determine
which ports are open, identifies common services associated with those
ports, and attempts to grab service banners for additional information.

It uses Python's threading module to scan multiple ports concurrently,
which significantly speeds up scanning large port ranges compared to
a single-threaded approach.
"""

import socket
import sys
import threading
import argparse
from datetime import datetime
from queue import Queue

# Lock used to prevent multiple threads from writing to stdout at the same
# time, which would otherwise produce garbled/interleaved console output.
print_lock = threading.Lock()

# Lookup table mapping well-known port numbers to their commonly
# associated service names. Used to give more descriptive scan output.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt"
}


def grab_banner(sock):
    """
    Attempt to read a service banner from an already-connected socket.

    Many services (e.g. FTP, SSH, SMTP) send an initial greeting message
    immediately after a connection is established. Reading this banner
    can help identify the exact software/version running on the port.

    Args:
        sock (socket.socket): An open, connected socket.

    Returns:
        str: The decoded banner text, or an empty string if none was
             received or an error/timeout occurred.
    """
    try:
        sock.settimeout(1)
        banner = sock.recv(1024)
        return banner.decode(errors="ignore").strip()
    except Exception:
        # Banner grabbing is best-effort; if it fails (timeout, closed
        # connection, etc.) we simply treat it as "no banner available".
        return ""


def scan_port(target, port, timeout, results):
    """
    Attempt to connect to a single port on the target host.

    If the connection succeeds (port is open), the port number, the
    associated service name, and any banner text are recorded and
    printed to the console. If the connection fails, the port is
    assumed to be closed or filtered and is silently skipped.

    Args:
        target (str): The resolved IP address of the target host.
        port (int): The TCP port number to scan.
        timeout (float): Number of seconds to wait for a connection
                          attempt before giving up.
        results (list): Shared list used to collect open-port results
                         across all scanning threads.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)

        # connect_ex() returns 0 on success instead of raising an
        # exception, which makes it convenient for scanning since most
        # connection attempts are expected to fail (closed ports).
        result = sock.connect_ex((target, port))

        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(sock)

            # Use the lock so output from concurrent threads doesn't
            # get mixed together on the console.
            with print_lock:
                results.append((port, service, banner))
                if banner:
                    print(f"[+] Port {port} ({service}) open - {banner}")
                else:
                    print(f"[+] Port {port} ({service}) open")

        sock.close()
    except socket.error:
        # Connection errors (refused, unreachable, etc.) simply mean
        # the port is not open; nothing further needs to be done.
        pass


def worker(target, timeout, results, q):
    """
    Thread worker function that continuously pulls ports from the shared
    queue and scans them until the queue is empty.

    Args:
        target (str): The resolved IP address of the target host.
        timeout (float): Socket timeout to use for each scan attempt.
        results (list): Shared list used to collect open-port results.
        q (queue.Queue): Thread-safe queue containing ports to scan.
    """
    while not q.empty():
        port = q.get()
        scan_port(target, port, timeout, results)
        q.task_done()


def resolve_target(target):
    """
    Resolve a hostname (or validate an IP address) into an IP address
    that can be used for socket connections.

    Args:
        target (str): Hostname or IP address supplied by the user.

    Returns:
        str: The resolved IP address.

    Exits:
        Terminates the program with an error message if the target
        cannot be resolved (e.g. invalid hostname).
    """
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve {target}")
        sys.exit(1)


def run_scan(target, start_port, end_port, threads, timeout):
    """
    Coordinate a full port scan across the given port range using a
    pool of worker threads.

    Sets up a queue containing every port to scan, spins up the
    requested number of worker threads to consume that queue, waits
    for all scanning to complete, and prints a summary.

    Args:
        target (str): Hostname or IP address of the scan target.
        start_port (int): First port in the range to scan (inclusive).
        end_port (int): Last port in the range to scan (inclusive).
        threads (int): Number of worker threads to use concurrently.
        timeout (float): Per-connection socket timeout in seconds.

    Returns:
        list: A list of (port, service, banner) tuples for every open
              port found during the scan.
    """
    ip = resolve_target(target)
    print(f"Scanning {target} ({ip})")
    print(f"Time started: {datetime.now()}")
    print("-" * 50)

    # Populate the queue with every port number in the requested range.
    q = Queue()
    results = []
    for port in range(start_port, end_port + 1):
        q.put(port)

    # Launch worker threads. Each thread pulls ports off the shared
    # queue independently, allowing many ports to be scanned in
    # parallel rather than one at a time.
    thread_list = []
    for _ in range(threads):
        t = threading.Thread(target=worker, args=(ip, timeout, results, q))
        t.daemon = True  # Allow the program to exit even if threads are still running.
        t.start()
        thread_list.append(t)

    # Block until every port in the queue has been processed.
    q.join()

    print("-" * 50)
    print(f"Scan completed at: {datetime.now()}")
    print(f"Total open ports found: {len(results)}")
    return results


def main():
    """
    Parse command-line arguments and kick off the port scan.

    Supported arguments:
        target      Hostname or IP address to scan (required).
        -p/--ports  Port range to scan, formatted as "start-end".
        -t/--threads  Number of concurrent worker threads to use.
        --timeout   Socket connection timeout in seconds.
    """
    parser = argparse.ArgumentParser(description="Simple TCP Port Scanner")
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port range e.g. 1-1024")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of threads")
    parser.add_argument("--timeout", type=float, default=0.5, help="Socket timeout in seconds")
    args = parser.parse_args()

    # Parse "start-end" port range string into two integers.
    try:
        start_port, end_port = map(int, args.ports.split("-"))
    except ValueError:
        print("Invalid port range format. Use e.g. 1-1024")
        sys.exit(1)

    run_scan(args.target, start_port, end_port, args.threads, args.timeout)


if __name__ == "__main__":
    # Entry point: only run main() when this script is executed directly,
    # not when it is imported as a module.
    main()
