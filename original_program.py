import socket
import sys
import threading
import argparse
from datetime import datetime
from queue import Queue

print_lock = threading.Lock()

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt"
}

def grab_banner(sock):
    try:
        sock.settimeout(1)
        banner = sock.recv(1024)
        return banner.decode(errors="ignore").strip()
    except Exception:
        return ""

def scan_port(target, port, timeout, results):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(sock)
            with print_lock:
                results.append((port, service, banner))
                if banner:
                    print(f"[+] Port {port} ({service}) open - {banner}")
                else:
                    print(f"[+] Port {port} ({service}) open")
        sock.close()
    except socket.error:
        pass

def worker(target, timeout, results, q):
    while not q.empty():
        port = q.get()
        scan_port(target, port, timeout, results)
        q.task_done()

def resolve_target(target):
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve {target}")
        sys.exit(1)

def run_scan(target, start_port, end_port, threads, timeout):
    ip = resolve_target(target)
    print(f"Scanning {target} ({ip})")
    print(f"Time started: {datetime.now()}")
    print("-" * 50)

    q = Queue()
    results = []
    for port in range(start_port, end_port + 1):
        q.put(port)

    thread_list = []
    for _ in range(threads):
        t = threading.Thread(target=worker, args=(ip, timeout, results, q))
        t.daemon = True
        t.start()
        thread_list.append(t)

    q.join()

    print("-" * 50)
    print(f"Scan completed at: {datetime.now()}")
    print(f"Total open ports found: {len(results)}")
    return results

def main():
    parser = argparse.ArgumentParser(description="Simple TCP Port Scanner")
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port range e.g. 1-1024")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of threads")
    parser.add_argument("--timeout", type=float, default=0.5, help="Socket timeout in seconds")
    args = parser.parse_args()

    try:
        start_port, end_port = map(int, args.ports.split("-"))
    except ValueError:
        print("Invalid port range format. Use e.g. 1-1024")
        sys.exit(1)

    run_scan(args.target, start_port, end_port, args.threads, args.timeout)

if __name__ == "__main__":
    main()
