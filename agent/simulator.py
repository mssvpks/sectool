import argparse
import random
import socket
import time
import urllib.request
import json


def check_in(api: str, token: str) -> None:
    hostname = socket.gethostname() or "simulated-endpoint"
    payload = {
        "hostname": f"{hostname}-sim",
        "ip_address": "127.0.0.1",
        "os_name": "Simulated Windows/Linux endpoint",
        "cpu_percent": round(random.uniform(15, 96), 1),
        "memory_percent": round(random.uniform(35, 88), 1),
        "disk_percent": round(random.uniform(40, 82), 1),
        "process_count": random.randint(90, 240),
        "network_connections": random.randint(45, 280),
        "software": [
            {"name": "openssl", "version": "3.0.9", "vendor": "OpenSSL"},
            {"name": "log4j", "version": "2.14.1", "vendor": "Apache"},
            {"name": "Chrome", "version": "126.0", "vendor": "Google"},
        ],
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{api.rstrip('/')}/api/agent/check-in",
        data=data,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as response:
        print(response.status, payload)


def main() -> None:
    parser = argparse.ArgumentParser(description="Send simulated endpoint telemetry to SecTool.")
    parser.add_argument("--api", default="http://localhost:8000")
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--token", default="agt_dev_enrollment_token")
    args = parser.parse_args()

    while True:
        check_in(args.api, args.token)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
