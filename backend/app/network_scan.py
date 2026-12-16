"""Bounded TCP-connect Nmap execution against the registered web host only."""
import asyncio
import ipaddress
import shutil
import socket
from urllib.parse import urlsplit
from xml.etree import ElementTree


async def scan_web_ports(target_url: str, checkpoint) -> dict:
    from .main import validate_public_http_url
    validate_public_http_url(target_url)
    parsed = urlsplit(target_url)
    host = parsed.hostname
    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    addresses = await asyncio.to_thread(socket.getaddrinfo, host, target_port, 0, socket.SOCK_STREAM)
    import os
    training = os.getenv("ENABLE_TRAINING_LAB") == "true" and host == "juice-shop" and target_port == 3000
    if not addresses or (not training and any(not ipaddress.ip_address(row[4][0]).is_global for row in addresses)):
        raise RuntimeError("The network scan target resolved to a disallowed address.")
    address = str(ipaddress.ip_address(addresses[0][4][0]))
    binary = shutil.which("nmap")
    if not binary:
        raise RuntimeError("Nmap is not installed on the backend.")
    ports = sorted({80, 443, target_port})
    args = [binary, "-sT", "-Pn", "-n", "--unprivileged", "--max-retries", "1", "--host-timeout", "45s",
            "-T3", "-p", ",".join(str(port) for port in ports), "-oX", "-"]
    if ":" in address:
        args.append("-6")
    process = await asyncio.create_subprocess_exec(*args, address, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    task = asyncio.create_task(process.communicate())
    try:
        for _ in range(60):
            checkpoint()
            if task.done():
                break
            await asyncio.sleep(1)
        else:
            raise RuntimeError("Nmap exceeded its one-minute limit.")
        stdout, _ = await task
        if process.returncode != 0:
            raise RuntimeError("Nmap could not finish the TCP port scan.")
        document = ElementTree.fromstring(stdout)
        if document.find("host") is None or document.find("runstats/finished").get("exit") != "success":
            raise RuntimeError("Nmap did not return a completed host assessment.")
        rows = []
        alerts = []
        for port in document.findall("host/ports/port"):
            state = port.find("state").get("state", "unknown")
            number = int(port.get("portid"))
            service = port.find("service")
            rows.append({"port": number, "protocol": "tcp", "state": state,
                         "service": service.get("name", "") if service is not None else ""})
            if state == "open":
                alerts.append({"alert": f"Open TCP port {number}", "name": "Nmap network observation", "risk": "Informational",
                    "url": target_url, "pluginId": "nmap-" + str(number), "method": "TCP connect", "param": str(number),
                    "evidence": f"Nmap observed TCP port {number} open on the registered host.",
                    "description": "An open port is an inventory observation, not proof of a vulnerability.",
                    "solution": "Verify this service is intended to be reachable and restrict unnecessary services."})
        return {"ports": rows, "alerts": alerts, "ports_requested": ports}
    finally:
        if process.returncode is None:
            process.kill()
        await task
