import asyncio
import datetime
import logging
import os
import re
import socket
import ssl
import struct
import uuid
import xml.etree.ElementTree as ET
import sys
from typing import Dict, List, Optional, Any, Tuple
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from base_agent import BaseAgent, logger

# Known cloud infrastructure provider keywords in ASN or reverse DNS
CLOUD_ASN_ORGS = [
    "amazon", "aws", "google", "gcp", "microsoft", "azure",
    "digitalocean", "linode", "akamai", "fastly", "cloudflare",
    "hetzner", "ovh", "vultr", "oracle", "alibaba"
]

CLOUD_HOSTNAME_KEYWORDS = [
    "compute.amazonaws.com", "elb.amazonaws.com", "s3.amazonaws.com",
    "googleusercontent.com", "cloudapp.azure.com", "azurewebsites.net",
    "digitaloceanspaces.com", "linodeobjects.com", "hetzner.com", "ovh.net"
]

# Additional targeted DevOps / Microservice / Cloud ports
CLOUD_EXTRA_PORTS = [
    2375, 2376, 4243,          # Docker daemon (plaintext / TLS / alternative)
    6443, 8001,                # Kubernetes API server / local proxy
    5000, 5001,                # Docker Registry (v2 API)
    9090, 9091, 9093,          # Prometheus / Pushgateway / Alertmanager
    8500, 8300, 8301,          # HashiCorp Consul (HTTP / RPC / Serf LAN)
    2379, 2380,                # CoreOS etcd (client API / peer)
    9200, 9300,                # Elasticsearch (HTTP REST / Transport)
    27017,                     # MongoDB database
    6379,                      # Redis in-memory store
    11211,                     # Memcached
    4040,                      # Apache Spark Web UI
    8888,                      # Jupyter Notebook / web server
    15672, 5672,               # RabbitMQ (Management HTTP API / AMQP)
]

CLOUD_PORT_NAMES = {
    2375: "docker-api",
    2376: "docker-api-tls",
    4243: "docker-api-alt",
    6443: "k8s-api",
    8001: "k8s-api-proxy",
    5000: "docker-registry",
    5001: "docker-registry-alt",
    9090: "prometheus-metrics",
    9091: "prometheus-pushgateway",
    9093: "alertmanager",
    8500: "consul-http",
    8300: "consul-rpc",
    8301: "consul-serf-lan",
    2379: "etcd-client",
    2380: "etcd-peer",
    9200: "elasticsearch-http",
    9300: "elasticsearch-transport",
    27017: "mongodb",
    6379: "redis",
    11211: "memcached",
    4040: "spark-ui",
    8888: "jupyter-notebook",
    15672: "rabbitmq-mgmt",
    5672: "amqp",
}

TLS_KNOWN_PORTS = {443, 8443, 9443, 10443, 4443, 8444, 2376, 6443, 465, 993, 995, 636}
HTTP_KNOWN_PORTS = {80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9000, 9443, 10443}

# Standard read-only MongoDB OP_QUERY for {"isMaster": 1} against "admin.$cmd"
_MONGO_ISMASTER_DOC = b"\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00"
_MONGO_ISMASTER_PROBE = (
    struct.pack("<iiii", 16 + 4 + 11 + 4 + 4 + len(_MONGO_ISMASTER_DOC), 1, 0, 2004)
    + struct.pack("<i", 0)
    + b"admin.$cmd\x00"
    + struct.pack("<ii", 0, 1)
    + _MONGO_ISMASTER_DOC
)

# Standard DNS-over-TCP query for "." NS IN (2-byte length prefix + 17-byte DNS header/question)
_DNS_TCP_BODY = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"
_DNS_TCP_PROBE = struct.pack("!H", len(_DNS_TCP_BODY)) + _DNS_TCP_BODY

# Protocol-aware banner probes
BANNER_PROBES = {
    21:    b"",                                                               # FTP: read greeting
    22:    b"",                                                               # SSH: read greeting
    23:    b"",                                                               # Telnet: read greeting
    25:    b"",                                                               # SMTP: read greeting
    53:    _DNS_TCP_PROBE,                                                    # DNS over TCP
    587:   b"",                                                               # SMTP submission
    80:    b"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",
    443:   b"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",
    8080:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",
    8443:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",
    554:   b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n",                          # RTSP
    2375:  b"GET /version HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # Docker Engine API
    2376:  b"GET /version HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # Docker Engine TLS
    4243:  b"GET /version HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # Docker Engine Alt
    6443:  b"GET /version HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # Kubernetes API
    8001:  b"GET /version HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # Kubernetes Proxy
    6379:  b"INFO server\r\n",                                                # Redis
    11211: b"stats\r\n",                                                      # Memcached
    9200:  b"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",         # Elasticsearch
    9300:  b"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",         # Elasticsearch Transport
    8500:  b"GET /v1/status/leader HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # Consul
    9090:  b"GET /metrics HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # Prometheus
    9091:  b"GET /metrics HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # Pushgateway
    9093:  b"GET /-/healthy HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n", # Alertmanager
    2379:  b"GET /version HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # etcd
    2380:  b"GET /version HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # etcd peer
    5000:  b"GET /v2/ HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",      # Docker Registry
    5001:  b"GET /v2/ HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",      # Docker Registry alt
    4040:  b"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",         # Spark UI
    8888:  b"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",         # Jupyter
    15672: b"GET /api/overview HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",  # RabbitMQ Mgmt
    5672:  b"AMQP\x00\x00\x09\x01",                                           # AMQP Handshake
    27017: _MONGO_ISMASTER_PROBE,                                             # MongoDB wire handshake
    3306:  b"",                                                               # MySQL: read greeting
    5432:  b"\x00\x00\x00\x08\x04\xd2\x16\x2f",                               # PostgreSQL SSLRequest
    5900:  b"",                                                               # VNC: read RFB greeting
}

# Services that should NEVER be publicly exposed without authentication
UNAUTHENTICATED_SERVICES = {
    6379:  "Redis",
    11211: "Memcached",
    9200:  "Elasticsearch",
    2375:  "Docker Daemon API",
    6443:  "Kubernetes API",
    8500:  "HashiCorp Consul",
    9090:  "Prometheus Metrics",
    2379:  "etcd Key-Value Store",
}

INTERNAL_DOMAIN_PATTERNS = [
    r"\.internal\b", r"\.local\b", r"\.corp\b", r"\.lan\b", r"\.priv\b",
    r"\.intranet\b", r"\.infra\b", r"\.dev\.corp\b",
    r"^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$",
    r"^192\.168\.\d{1,3}\.\d{1,3}$",
    r"^172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}$"
]

# Minimum time between two failed scans before confirming a port closure (seconds)
CLOSURE_HYSTERESIS_MIN_SECONDS = 600


class PortScannerAgent(BaseAgent):
    def __init__(self):
        super().__init__("port_scanner", "Port Scanner Tool")

    def _is_cloud_host(self, asn_org: str, hostname: str = "", ip: str = "") -> bool:
        """Return True if the ASN organisation or hostname indicates a known cloud provider."""
        combined = f"{asn_org} {hostname} {ip}".lower()
        if any(kw in combined for kw in CLOUD_ASN_ORGS):
            return True
        if any(kw in combined for kw in CLOUD_HOSTNAME_KEYWORDS):
            return True
        return False

    @staticmethod
    def validate_devops_service(port: int, banner: Optional[str], tls_cert: Optional[Dict[str, Any]] = None) -> Tuple[bool, bool]:
        """
        Validate whether a banner / TLS certificate proves a genuine DevOps / database service
        is running on `port` (preventing SYN-proxies, CDNs, and generic web servers from triggering FPs).
        Returns (is_confirmed_service, is_unauthenticated).
        """
        b = banner or ""
        b_lower = b.lower()
        is_http_200 = bool(re.match(r"^HTTP/1\.[01]\s+200\b", b))

        if port in (2375, 2376, 4243):
            confirmed = ('"apiversion"' in b_lower and '"ostype"' in b_lower) or ("server: docker/" in b_lower)
            unauth = confirmed and is_http_200 and '"apiversion"' in b_lower
            return confirmed, unauth

        if port in (6443, 8001):
            cert_k8s = False
            if isinstance(tls_cert, dict):
                cert_fields = " ".join([
                    str(tls_cert.get("subject_cn", "")),
                    str(tls_cert.get("issuer_cn", "")),
                    str(tls_cert.get("issuer_org", "")),
                    " ".join(str(x) for x in (tls_cert.get("sans") or []))
                ]).lower()
                cert_k8s = any(k in cert_fields for k in ("kubernetes", "k8s", "eks", "aks", "gke"))
            body_k8s = ('"gitversion"' in b_lower and '"major"' in b_lower) or (
                '"apiversion"' in b_lower and '"kind"' in b_lower and '"status"' in b_lower
            )
            confirmed = body_k8s or cert_k8s
            unauth = ('"gitversion"' in b_lower and '"major"' in b_lower and is_http_200)
            return confirmed, unauth

        if port in (5000, 5001):
            confirmed = "docker-distribution-api-version" in b_lower
            unauth = confirmed and is_http_200
            return confirmed, unauth

        if port in (9090, 9091, 9093):
            has_metrics = ("# help " in b_lower and "# type " in b_lower)
            confirmed = has_metrics or any(h in b_lower for h in ("prometheus", "alertmanager", "pushgateway"))
            unauth = has_metrics and is_http_200
            return confirmed, unauth

        if port in (8500, 8300, 8301):
            confirmed = "x-consul-" in b_lower or "consul" in b_lower
            unauth = "x-consul-" in b_lower and is_http_200
            return confirmed, unauth

        if port in (2379, 2380):
            confirmed = '"etcdserver"' in b_lower or '"etcdcluster"' in b_lower
            unauth = confirmed and is_http_200
            return confirmed, unauth

        if port == 9200:
            confirmed = '"cluster_name"' in b_lower and (
                "you know, for search" in b_lower or '"lucene_version"' in b_lower or "opensearch" in b_lower
            )
            unauth = confirmed and is_http_200
            return confirmed, unauth

        if port == 9300:
            confirmed = "this is not an http port" in b_lower
            return confirmed, False

        if port == 27017:
            confirmed = b.startswith("MongoDB Wire Protocol") or ("maxwireversion" in b_lower) or ("ismaster" in b_lower)
            return confirmed, False

        if port == 6379:
            has_info = "redis_version:" in b_lower
            confirmed = has_info or b.startswith(("-NOAUTH", "-ERR", "+PONG"))
            return confirmed, has_info

        if port == 11211:
            has_stats = "stat version " in b_lower or "stat pid " in b_lower
            return has_stats, has_stats

        if port == 4040:
            confirmed = "spark jobs" in b_lower or "apache spark" in b_lower
            return confirmed, False

        if port == 8888:
            confirmed = "jupyter" in b_lower or "notebook" in b_lower and "_xsrf" in b_lower
            return confirmed, False

        if port == 15672:
            confirmed = "rabbitmq" in b_lower or '"management_version"' in b_lower
            return confirmed, False

        if port == 5672:
            confirmed = b.startswith("AMQP")
            return confirmed, False

        return False, False

    @staticmethod
    def _is_phantom_service_record(svc: Dict[str, Any]) -> bool:
        """
        Identify legacy/raw phantom service records (e.g. Nmap 'tcpwrapped' SYN-proxy artifacts
        or unverified bare-TCP cloud hunt entries) so they are never treated as valid open ports.
        """
        svc_name = (svc.get("service") or "").strip().lower()
        if svc_name in ("tcpwrapped", "filtered", "closed"):
            return True
        if svc.get("is_cloud_extra") and not svc.get("banner") and not svc.get("software"):
            return True
        return False

    async def resolve_host_ip(self, host: str) -> Optional[str]:
        """Resolve hostname to IPv4/IPv6 using system DNS; returns None if unresolvable."""
        loop = asyncio.get_event_loop()
        try:
            infos = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)),
                timeout=5.0
            )
            if infos:
                return infos[0][4][0]
        except Exception:
            pass
        return None

    async def run_nmap(self, target: str, task_id=None) -> Tuple[str, bool]:
        """
        Run standard optimized Nmap scan across top 1000 TCP ports with resilient WAN parameters.
        Returns (xml_output, scan_healthy).
        Updates task last_activity periodically so long scans are not mistaken for stalled tasks.
        """
        logger.info(f"Running resilient Nmap scan on {target}")
        cmd = [
            "nmap", "-sT", "-Pn", "--top-ports", "1000", "-sV",
            "--max-retries", "3",
            "--min-rtt-timeout", "100ms",
            "--max-rtt-timeout", "1500ms",
            "--max-rate", "120",
            "--host-timeout", "5m",
            "-T3", target, "-oX", "-"
        ]

        heartbeat_stop = asyncio.Event()

        async def _keep_task_alive():
            while not heartbeat_stop.is_set():
                try:
                    await asyncio.wait_for(heartbeat_stop.wait(), timeout=25.0)
                except asyncio.TimeoutError:
                    if task_id and hasattr(self, "touch_task_activity"):
                        await self.touch_task_activity(task_id)

        hb_task = asyncio.create_task(_keep_task_alive())
        try:
            stdout, stderr = await self.run_command(cmd, timeout=360)
            if stderr:
                logger.warning(f"Nmap stderr: {stderr}")
                stderr_lower = stderr.lower()
                if "failed to resolve" in stderr_lower or "0 hosts scanned" in stderr_lower:
                    return stdout or "<nmaprun></nmaprun>", False
            if not stdout or "<nmaprun" not in stdout:
                return "<nmaprun></nmaprun>", False
            return stdout, True
        except Exception as e:
            logger.warning(f"Nmap scan for {target} timed out or failed ({e}); marking scan unhealthy")
            return "<nmaprun></nmaprun>", False
        finally:
            heartbeat_stop.set()
            hb_task.cancel()

    async def _probe_http_port(self, host: str, port: int, is_tls: bool, timeout: float = 5.0, connect_target: Optional[str] = None) -> bool:
        """Verify an HTTP/HTTPS port actually speaks HTTP and returns a valid status code."""
        try:
            import httpx
            scheme = "https" if is_tls else "http"
            target_host = connect_target or host
            url = f"{scheme}://{target_host}:{port}/"
            transport = httpx.AsyncHTTPTransport(local_address="0.0.0.0", verify=False)
            async with httpx.AsyncClient(transport=transport, timeout=timeout, follow_redirects=False) as client:
                r = await client.get(
                    url,
                    headers={"Host": host, "User-Agent": self.user_agent, "Connection": "close"}
                )
                if r.status_code is not None and 100 <= r.status_code < 600:
                    return True
        except Exception:
            pass
        return False

    async def _probe_tls_handshake(self, host: str, port: int, timeout: float = 5.0, connect_target: Optional[str] = None) -> bool:
        """Verify a port completes a genuine TLS handshake and presents a peer certificate."""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            loop = asyncio.get_event_loop()
            dial_host = connect_target or host

            def _handshake():
                with socket.create_connection((dial_host, port), timeout=timeout) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        der = ssock.getpeercert(binary_form=True)
                        return bool(der)

            return await asyncio.wait_for(loop.run_in_executor(None, _handshake), timeout=timeout + 1.5)
        except Exception:
            return False

    async def verify_single_port(
        self,
        host: str,
        port: int,
        is_tls: bool = False,
        service_name: str = "",
        retries: int = 3,
        timeout: float = 5.0,
        fallback_ip: Optional[str] = None,
        strict_http: bool = False
    ) -> bool:
        """
        Actively verify if a specific port is genuinely open using protocol-aware checks.
        NEVER returns True on a bare TCP SYN-ACK alone, eliminating SYN-proxy, tarpit,
        and dead load-balancer false positives.
        """
        svc_lower = (service_name or "").lower()
        expect_tls = is_tls or (port in TLS_KNOWN_PORTS) or (svc_lower in ("https", "ssl", "tls", "ssl/http"))
        expect_http = strict_http or (port in (80, 443, 8080, 8443, 8000, 3000, 9000, 9443, 10443)) or (svc_lower in ("http", "https", "http-alt", "http-proxy"))

        targets_to_try = [host]
        if fallback_ip and fallback_ip not in ("N/A", "", host):
            targets_to_try.append(fallback_ip)

        for attempt in range(retries):
            for dial_target in targets_to_try:
                # 1. DevOps / Cloud specific services require protocol signature confirmation
                if port in CLOUD_PORT_NAMES and not strict_http:
                    banner = await self.grab_service_banner(dial_target, port, svc_lower, is_tls=expect_tls, host_header=host)
                    tls_cert = None
                    if expect_tls:
                        tls_cert = await self.grab_tls_certificate(host, port, emit_alerts=False, connect_target=dial_target)
                    confirmed, _ = self.validate_devops_service(port, banner, tls_cert)
                    if confirmed:
                        return True
                    # Note: ports like 5000 / 8888 / 8001 could also host standard HTTP web apps found by Nmap
                    if svc_lower in ("http", "https") and await self._probe_http_port(host, port, expect_tls, timeout=timeout, connect_target=dial_target):
                        return True
                    continue

                # 2. HTTP / HTTPS ports must speak valid HTTP (or complete TLS handshake if non-HTTP over TLS)
                if expect_http:
                    if await self._probe_http_port(host, port, expect_tls, timeout=timeout, connect_target=dial_target):
                        return True
                    # Some ports like 8080/8443 swap TLS expectation
                    if port in (8080, 8443) and not strict_http:
                        if await self._probe_http_port(host, port, not expect_tls, timeout=timeout, connect_target=dial_target):
                            return True
                    continue

                # 3. Other TLS ports must complete a real TLS handshake with peer certificate
                if expect_tls:
                    if await self._probe_tls_handshake(host, port, timeout=timeout, connect_target=dial_target):
                        return True
                    continue

                # 4. Non-HTTP / Non-TLS ports (SSH, FTP, SMTP, DNS 53, MySQL, etc.):
                # Require actual protocol banner / response bytes (not a 0-byte tcpwrapped socket)
                banner = await self.grab_service_banner(dial_target, port, svc_lower, is_tls=False, host_header=host)
                if banner:
                    return True

            if attempt < retries - 1:
                await asyncio.sleep(1.2 * (attempt + 1))

        return False

    async def check_web_ports(self, host: str) -> List[Dict[str, Any]]:
        """
        Directly verify standard web ports (80, 443, 8080, 8443) using strict HTTP/HTTPS probes.
        Requires a genuine HTTP response status code so firewall SYN-proxies never inject fake web ports.
        """
        web_services = []
        for port, proto_name, is_tls in [(443, "https", True), (80, "http", False), (8443, "https", True), (8080, "http", False)]:
            opened = await self.verify_single_port(
                host, port, is_tls=is_tls, service_name=proto_name, retries=2, timeout=5.0, strict_http=True
            )
            if opened:
                web_services.append({
                    "port": port,
                    "protocol": "tcp",
                    "service": proto_name,
                    "software": "",
                    "version": "",
                    "is_tls": is_tls,
                    "nmap_method": "http_verified"
                })
        return web_services

    async def scan_cloud_ports(self, host: str, extra_ports: List[int]) -> List[Dict[str, Any]]:
        """
        Probe targeted cloud/DevOps ports and STRICTLY validate protocol banners / TLS certificates
        before reporting any port as open. Eliminates TCP SYN-proxy and load-balancer false positives.
        """
        sem = asyncio.Semaphore(8)

        async def check_port(port: int) -> Optional[Dict[str, Any]]:
            async with sem:
                try:
                    conn = asyncio.open_connection(host, port)
                    _, writer = await asyncio.wait_for(conn, timeout=3.5)
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                except Exception:
                    return None

                # Socket connected — now require genuine DevOps protocol confirmation
                service_name = CLOUD_PORT_NAMES.get(port, "unknown")
                is_tls = port in (2376, 6443)
                banner = await self.grab_service_banner(host, port, service_name, is_tls=is_tls)
                tls_cert = None
                if is_tls:
                    tls_cert = await self.grab_tls_certificate(host, port, emit_alerts=False)

                confirmed, unauth = self.validate_devops_service(port, banner, tls_cert)
                if not confirmed:
                    logger.debug(f"[Cloud Port Hunt] Ignored {host}:{port} - TCP connected but failed {service_name} protocol validation.")
                    return None

                svc_entry: Dict[str, Any] = {
                    "port": port,
                    "protocol": "tcp",
                    "service": service_name,
                    "software": "",
                    "version": "",
                    "is_tls": is_tls,
                    "is_cloud_extra": True,
                    "protocol_confirmed": True,
                    "unauthenticated_confirmed": unauth,
                }
                if banner:
                    svc_entry["banner"] = banner
                if tls_cert:
                    svc_entry["tls_cert"] = tls_cert
                return svc_entry

        results = await asyncio.gather(*(check_port(p) for p in extra_ports))
        return [r for r in results if r is not None]

    def parse_nmap_xml(self, xml_data: str) -> Tuple[str, List[Dict[str, Any]], int]:
        """
        Parse Nmap XML output.
        Automatically discards 'tcpwrapped' SYN-proxy artifacts and tracks unverified table-guessed ports.
        Returns (ip, services, tcpwrapped_count).
        """
        services = []
        ip = "N/A"
        tcpwrapped_count = 0
        try:
            root = ET.fromstring(xml_data)
            for host in root.findall('host'):
                addr = host.find('address')
                if addr is not None:
                    ip = addr.get('addr') or "N/A"

                for port in host.findall('.//port'):
                    p_id = port.get('portid')
                    proto = port.get('protocol')
                    state_el = port.find('state')
                    if state_el is not None and state_el.get('state') == 'open':
                        service = port.find('service')
                        service_name = service.get('name', 'unknown') if service is not None else 'unknown'
                        soft = service.get('product', '') if service is not None else ''
                        version = service.get('version', '') if service is not None else ''
                        tunnel = service.get('tunnel', '') if service is not None else ''
                        method = service.get('method', 'table') if service is not None else 'table'
                        conf = int(service.get('conf', '0')) if (service is not None and str(service.get('conf', '0')).isdigit()) else 0

                        # Filter out tcpwrapped ports immediately (firewall SYN-proxy / TCP wrapper reset)
                        if service_name.lower() in ('tcpwrapped', 'filtered', 'closed'):
                            tcpwrapped_count += 1
                            continue

                        p_num = int(p_id)
                        is_tls = (tunnel == 'ssl') or (service_name in ('https', 'ssl', 'tls', 'ssl/http')) or (p_num in TLS_KNOWN_PORTS)

                        services.append({
                            "port": p_num,
                            "protocol": proto,
                            "service": service_name,
                            "software": soft,
                            "version": version,
                            "is_tls": is_tls,
                            "nmap_method": method,
                            "nmap_conf": conf,
                        })
        except Exception as e:
            logger.error(f"Error parsing Nmap XML: {e}")
        return ip, services, tcpwrapped_count

    async def filter_unverified_nmap_ports(self, target: str, nmap_services: List[Dict[str, Any]], tcpwrapped_count: int, fallback_ip: str = "N/A") -> List[Dict[str, Any]]:
        """
        Filter out firewall tarpit / silent SYN-proxy ports from Nmap output on EVERY scan (including initial baseline).
        Any port where Nmap only guessed the service name from /etc/services (`method == 'table'` and no product)
        must pass active protocol/banner/TLS verification to be retained.
        """
        if not nmap_services:
            return []

        unprobed = [
            s for s in nmap_services
            if s.get("nmap_method") == "table" and not s.get("software") and s.get("nmap_conf", 0) <= 3
        ]

        # If host exhibited heavy SYN-proxy behavior (> 10 tcpwrapped or > 10 unprobed ports),
        # drop all unprobed ports immediately unless they are standard web ports (handled by check_web_ports)
        if tcpwrapped_count >= 10 or len(unprobed) > 10:
            logger.warning(
                f"[Anti-Flap] SYN-proxy / tarpit signature on {target} "
                f"(tcpwrapped={tcpwrapped_count}, unprobed_open={len(unprobed)}). Retaining only protocol-probed services."
            )
            return [
                s for s in nmap_services
                if not (s.get("nmap_method") == "table" and not s.get("software") and s.get("nmap_conf", 0) <= 3)
            ]

        # For smaller counts (1..10) of unprobed ports, actively verify each one speaks an application protocol
        verified = []
        for s in nmap_services:
            if s.get("nmap_method") == "table" and not s.get("software") and s.get("nmap_conf", 0) <= 3:
                ok = await self.verify_single_port(
                    target,
                    s["port"],
                    is_tls=bool(s.get("is_tls")),
                    service_name=s.get("service", ""),
                    retries=2,
                    timeout=4.5,
                    fallback_ip=fallback_ip
                )
                if not ok:
                    logger.info(f"[Anti-Flap] Filtered silent/unverified port {target}:{s['port']} ({s.get('service')}) - no protocol response.")
                    continue
            verified.append(s)
        return verified

    # ------------------------------------------------------------------
    # 1. TLS Certificate Harvesting per Port
    # ------------------------------------------------------------------
    async def grab_tls_certificate(
        self,
        host: str,
        port: int,
        root_domain: str = "",
        emit_alerts: bool = True,
        connect_target: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Connect via TLS and parse the X.509 peer certificate using the cryptography library.
        """
        try:
            from cryptography import x509
            from cryptography.x509.oid import ExtensionOID, NameOID
            import datetime as dt

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            loop = asyncio.get_event_loop()
            dial_host = connect_target or host

            def _get_cert_der():
                with socket.create_connection((dial_host, port), timeout=4) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        return ssock.getpeercert(binary_form=True)

            der_bytes = await asyncio.wait_for(
                loop.run_in_executor(None, _get_cert_der), timeout=6.0
            )
            if not der_bytes:
                return None

            cert = x509.load_der_x509_certificate(der_bytes)

            try:
                subject_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            except Exception:
                subject_cn = ""

            try:
                issuer_org = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value
            except Exception:
                issuer_org = ""
            try:
                issuer_cn = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            except Exception:
                issuer_cn = ""

            sans = []
            try:
                san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                sans = [name.value for name in san_ext.value]
            except Exception:
                pass

            not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
            not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
            now = dt.datetime.now(dt.timezone.utc)
            days_until_expiry = (not_after - now).days
            expiring_soon = 0 <= days_until_expiry <= 30
            expired = days_until_expiry < 0
            self_signed = (cert.issuer == cert.subject)

            leaked_internal = []
            for san in sans:
                for pat in INTERNAL_DOMAIN_PATTERNS:
                    if re.search(pat, str(san), re.IGNORECASE):
                        leaked_internal.append(str(san))
                        break

            try:
                sig_alg = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
            except Exception:
                sig_alg = "unknown"

            cert_data = {
                "subject_cn": subject_cn,
                "issuer_org": issuer_org,
                "issuer_cn": issuer_cn,
                "sans": sans,
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "days_until_expiry": days_until_expiry,
                "expiring_soon": expiring_soon,
                "expired": expired,
                "self_signed": self_signed,
                "leaked_internal_sans": leaked_internal,
                "serial_number": str(cert.serial_number),
                "signature_algorithm": sig_alg,
                "port": port,
            }

            if emit_alerts:
                if expired:
                    await self.create_alert(
                        title=f"TLS Certificate Expired: {host}:{port}",
                        description=(
                            f"The TLS certificate on {host}:{port} expired {abs(days_until_expiry)} days ago "
                            f"({not_after.strftime('%Y-%m-%d')}). Subject CN: {subject_cn or 'N/A'}, Issuer: {issuer_org or issuer_cn or 'N/A'}."
                        ),
                        target=host,
                        risk_level="high",
                        details=cert_data,
                        exploitation_suggestions=[
                            "Replace the expired certificate immediately to restore trusted encryption.",
                            "Audit automated renewal pipelines (e.g. Certbot, AWS ACM) on the host."
                        ],
                        alert_type="tls_cert_expired",
                        root_domain=root_domain
                    )
                elif expiring_soon:
                    await self.create_alert(
                        title=f"TLS Certificate Expiring Soon: {host}:{port}",
                        description=(
                            f"The TLS certificate on {host}:{port} expires in {days_until_expiry} days "
                            f"({not_after.strftime('%Y-%m-%d')}). Subject CN: {subject_cn or 'N/A'}, Issuer: {issuer_org or issuer_cn or 'N/A'}."
                        ),
                        target=host,
                        risk_level="medium",
                        details=cert_data,
                        exploitation_suggestions=[
                            f"Renew certificate for {subject_cn or host} before {not_after.strftime('%Y-%m-%d')}.",
                            "Verify automated renewal job timers and renewal hooks."
                        ],
                        alert_type="tls_cert_expiry",
                        root_domain=root_domain
                    )

                if leaked_internal:
                    await self.create_alert(
                        title=f"Internal Domain / IP Leaked in TLS Certificate SAN: {host}:{port}",
                        description=(
                            f"The TLS certificate on {host}:{port} exposes internal infrastructure identifiers in its "
                            f"Subject Alternative Names (SANs): {', '.join(leaked_internal[:6])}. "
                            f"This leaks internal network topology, server roles, and naming conventions to public observers."
                        ),
                        target=host,
                        risk_level="medium",
                        details={
                            "port": port,
                            "leaked_internal": leaked_internal,
                            "all_sans": sans,
                            "subject_cn": subject_cn,
                            "issuer": issuer_org or issuer_cn
                        },
                        exploitation_suggestions=[
                            "Separate public-facing certificates from internal hostnames during certificate issuance.",
                            "Issue private CA certificates for internal endpoints instead of listing them on public certs."
                        ],
                        alert_type="tls_internal_domain_leak",
                        root_domain=root_domain
                    )

                if self_signed and not expired:
                    await self.create_alert(
                        title=f"Self-Signed TLS Certificate: {host}:{port}",
                        description=(
                            f"The TLS certificate on {host}:{port} is self-signed (Issuer == Subject: {subject_cn}). "
                            f"Clients cannot verify the CA chain, which may indicate an unmanaged development or test deployment."
                        ),
                        target=host,
                        risk_level="low",
                        details=cert_data,
                        exploitation_suggestions=[
                            "Deploy a certificate from a trusted public CA (e.g. Let's Encrypt) for production services.",
                            "Verify whether this host is an unauthorized development server."
                        ],
                        alert_type="tls_cert_self_signed",
                        root_domain=root_domain
                    )

            return cert_data

        except asyncio.TimeoutError:
            logger.debug(f"[TLS Cert] Timeout connecting to {host}:{port}")
        except Exception as e:
            logger.debug(f"[TLS Cert] Could not grab certificate from {host}:{port}: {e}")
        return None

    # ------------------------------------------------------------------
    # 2. Raw Service Banner Grabbing on Non-HTTP / HTTP Ports
    # ------------------------------------------------------------------
    async def grab_service_banner(
        self,
        host: str,
        port: int,
        service_name: str = "",
        is_tls: bool = False,
        host_header: Optional[str] = None
    ) -> Optional[str]:
        """
        Send a protocol-aware probe to an open port and read the response banner.
        Supports both raw TCP and TLS-wrapped connections.
        Returns the parsed banner string (up to 400 chars), or None if 0 bytes / failed.
        """
        hdr_host = host_header or host
        probe = BANNER_PROBES.get(port)
        if probe is None:
            if service_name in ("http", "https", "http-alt", "http-proxy"):
                probe = b"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            else:
                probe = b""

        if isinstance(probe, bytes) and b"{host}" in probe:
            probe = probe.replace(b"{host}", hdr_host.encode())

        try:
            ssl_context = None
            server_hostname = hdr_host if is_tls or port in TLS_KNOWN_PORTS or service_name in ('https', 'ssl', 'tls', 'ssl/http') else None
            if server_hostname:
                ssl_context = ssl.create_default_context()
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE

            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl_context, server_hostname=server_hostname),
                timeout=4.5
            )

            if probe:
                writer.write(probe)
                await writer.drain()

            data = await asyncio.wait_for(reader.read(1024), timeout=3.5)
            # If passive greeting wait returned empty on an unknown port, try generic CRLF nudge once
            if not data and not probe:
                writer.write(b"\r\n")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(512), timeout=2.0)

            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            if not data:
                return None

            # Special binary protocol decoders
            # 1. DNS over TCP (2-byte length prefix + transaction ID 0x1234)
            if port == 53 and len(data) >= 14 and data[2:4] == b"\x12\x34":
                return f"DNS TCP Responder ({len(data)}B)"

            # 2. MongoDB OP_REPLY wire header (opCode == 1 in bytes 12..16)
            if port == 27017 and len(data) >= 36:
                _, _, _, opcode = struct.unpack("<iiii", data[:16])
                decoded_latin = data.decode("latin1", errors="ignore")
                if opcode == 1 and ("ismaster" in decoded_latin.lower() or "maxwireversion" in decoded_latin.lower()):
                    return f"MongoDB Wire Protocol ({decoded_latin[:200]})"

            # 3. PostgreSQL SSLRequest response ('S' or 'N') or ErrorResponse ('E')
            if port == 5432 and data in (b"S", b"N"):
                return f"PostgreSQL (SSL={'supported' if data == b'S' else 'disabled'})"

            # 4. MySQL greeting packet
            if port == 3306 and len(data) > 5 and data[4] == 10:
                try:
                    server_ver = data[5:].split(b'\x00')[0].decode('latin1')
                    return f"MySQL Protocol 10 ({server_ver})"
                except Exception:
                    pass

            # 5. AMQP protocol header
            if port == 5672 and data.startswith(b"AMQP"):
                return f"AMQP {list(data[:8])}"

            # 6. VNC RFB greeting
            if data.startswith(b"RFB "):
                return data.decode("ascii", errors="replace").strip()

            banner = data.decode("utf-8", errors="replace").strip()
            if port == 6379 and "redis_version:" in banner:
                lines = [line.strip() for line in banner.splitlines() if line.startswith(("redis_version:", "os:", "process_id:"))]
                return "Redis " + ", ".join(lines)

            if port == 11211 and "STAT version" in banner:
                for line in banner.splitlines():
                    if "STAT version" in line:
                        return f"Memcached ({line.strip()})"

            return banner[:400] if banner else None

        except Exception as e:
            logger.debug(f"[Banner] Could not grab banner from {host}:{port}: {e}")
        return None

    def _select_valid_baseline(self, old_systems: List[Dict[str, Any]], target: str) -> Tuple[Optional[Dict[str, Any]], set]:
        """
        Find the most reliable previous scan baseline for `target` and collect historically verified ports.
        - Ignores corrupted empty (`services: []`) scans when an earlier scan had valid open ports
          (unless closure was explicitly confirmed via multi-scan hysteresis).
        - Strips legacy phantom (`tcpwrapped` / unverified `is_cloud_extra`) entries from baseline comparison.
        """
        target_entries = [s for s in (old_systems or []) if s.get("target") == target]
        if not target_entries:
            return None, set()

        historically_known_ports = set()
        for entry in target_entries:
            for svc in (entry.get("services") or []):
                if not self._is_phantom_service_record(svc):
                    historically_known_ports.add(svc["port"])

        latest = target_entries[-1]
        latest_clean = [s for s in (latest.get("services") or []) if not self._is_phantom_service_record(s)]

        if latest_clean or latest.get("closure_confirmed") is True:
            baseline = dict(latest)
            baseline["services"] = latest_clean
            return baseline, historically_known_ports

        # Latest entry had 0 valid services without confirmed closure — check earlier entries
        for prev in reversed(target_entries[:-1]):
            prev_clean = [s for s in (prev.get("services") or []) if not self._is_phantom_service_record(s)]
            if prev_clean:
                baseline = dict(prev)
                baseline["services"] = prev_clean
                return baseline, historically_known_ports
            if prev.get("closure_confirmed") is True:
                baseline = dict(prev)
                baseline["services"] = []
                return baseline, historically_known_ports

        baseline = dict(latest)
        baseline["services"] = []
        return baseline, historically_known_ports

    async def create_port_alert(
        self,
        root_domain: str,
        target: str,
        old_ports: List[Dict[str, Any]],
        new_ports: List[Dict[str, Any]],
        historically_known_ports: Optional[set] = None
    ):
        """Create an alert for verified opened/closed ports and record timeline history."""
        domain_doc = await self.domains_col.find_one({"domain": root_domain})
        if domain_doc and self.is_first_scan_cycle(domain_doc):
            logger.info(f"[FIRST-SCAN SUPPRESSED] Suppressed port change detection during initial domain scan for target '{target}' (domain: '{root_domain}')")
            return False

        old_set = {f"{p['port']}/{p.get('protocol', 'tcp')}" for p in old_ports if not self._is_phantom_service_record(p)}
        new_set = {f"{p['port']}/{p.get('protocol', 'tcp')}" for p in new_ports if not self._is_phantom_service_record(p)}

        added = new_set - old_set
        removed = old_set - new_set

        # Suppress false "OPENED" alerts when old_set was empty only due to an earlier transient drop
        # for ports that were already historically recorded on this exact target
        if not old_set and added and historically_known_ports:
            truly_new = {p_str for p_str in added if int(p_str.split("/")[0]) not in historically_known_ports}
            if len(truly_new) < len(added):
                logger.info(
                    f"[Anti-Flap] Suppressed {len(added) - len(truly_new)} historically known port(s) on {target} "
                    f"recovering from an earlier empty scan."
                )
                added = truly_new

        if not added and not removed:
            return False

        sorted_old = sorted(old_set, key=lambda x: int(x.split("/")[0]))
        sorted_new = sorted(new_set, key=lambda x: int(x.split("/")[0]))
        sorted_added = sorted(added, key=lambda x: int(x.split("/")[0]))
        sorted_removed = sorted(removed, key=lambda x: int(x.split("/")[0]))

        title = f"Port Change Detected: {target}"
        changes = []
        if sorted_added:
            changes.append(f"OPENED: {', '.join(sorted_added)}")
        if sorted_removed:
            changes.append(f"CLOSED: {', '.join(sorted_removed)}")

        description = " | ".join(changes)
        risk = "high" if any(p.split('/')[0] in ['22', '3389', '21', '23', '445', '2375', '6443', '27017', '6379'] for p in sorted_added) else "medium"

        details = (
            f"A verified change in open ports was detected for {target}.\n\n"
            f"Previous ports: {', '.join(sorted_old) or 'None'}\n"
            f"New ports: {', '.join(sorted_new) or 'None'}"
        )
        guidance = (
            "### Port Delta Review\n\n"
            "1. **Identify Service**: Inspect banners and TLS certificates on newly opened ports.\n"
            "2. **Verify Ingress Rules**: Confirm whether newly exposed ports are intentionally public.\n"
            "3. **Decommission Tracking**: If services were closed, confirm whether this reflects planned maintenance."
        )

        now_iso = datetime.datetime.utcnow().isoformat()
        history_events = []
        if sorted_added:
            history_events.append({
                "timestamp": now_iso,
                "event_type": "port_opened",
                "target": target,
                "details": f"Ports opened: {', '.join(sorted_added)}",
                "severity": "high" if risk == "high" else "medium"
            })
        if sorted_removed:
            history_events.append({
                "timestamp": now_iso,
                "event_type": "port_closed",
                "target": target,
                "details": f"Ports closed: {', '.join(sorted_removed)}",
                "severity": "low"
            })
        if history_events:
            try:
                await self.domains_col.update_one(
                    {"domain": root_domain},
                    {"$push": {"history": {"$each": history_events, "$slice": -300}}}
                )
            except Exception as he:
                logger.warning(f"Failed to record port change history: {he}")

        # Include description in extra_key so distinct legitimate port changes over time aren't permanently masked,
        # while identical change states remain deduplicated
        return await self.create_alert(
            title,
            description,
            target,
            risk,
            details,
            guidance,
            extra_key=description,
            alert_type="port_scanner_changes",
            root_domain=root_domain
        )

    async def update_scan_results_in_db(
        self,
        root_domain: str,
        target: str,
        ip: str,
        services: List[Dict[str, Any]],
        scan_healthy: bool = True
    ) -> Tuple[set, List[Dict[str, Any]]]:
        """
        Verify port deltas with protocol-level confirmation and 2-cycle closure hysteresis,
        then persist a clean, bounded `systems` history in MongoDB.
        """
        domain_doc = await self.domains_col.find_one({"domain": root_domain})
        old_systems = domain_doc.get("systems", []) if domain_doc else []

        baseline_scan, historically_known_ports = self._select_valid_baseline(old_systems, target)
        verified_services = [dict(s, miss_count=0) for s in (services or []) if not self._is_phantom_service_record(s)]

        now_dt = datetime.datetime.utcnow()
        now_iso = now_dt.isoformat()

        # Guard against concurrent duplicate scans completing within 60 seconds of each other
        target_entries = [s for s in old_systems if s.get("target") == target]
        if target_entries:
            try:
                last_ts_raw = target_entries[-1].get("last_scanned", "")
                last_dt = datetime.datetime.fromisoformat(last_ts_raw.replace("Z", ""))
                if (now_dt - last_dt).total_seconds() < 60 and not verified_services and (target_entries[-1].get("services") or []):
                    logger.warning(f"[Anti-Flap] Ignoring empty duplicate scan on {target} within 60s of prior scan.")
                    return set(), target_entries[-1].get("services") or []
            except Exception:
                pass

        # If Nmap/DNS failed completely and no web/cloud services were reachable, preserve previous state untouched
        if not scan_healthy and not verified_services:
            resolved_ip = await self.resolve_host_ip(target)
            if not resolved_ip:
                logger.warning(f"[Anti-Flap] DNS/scan failed for {target}; preserving baseline without updating systems or alerting.")
            else:
                logger.warning(f"[Anti-Flap] Unhealthy Nmap scan with 0 ports for {target}; preserving baseline.")
            prev_svcs = baseline_scan.get("services", []) if baseline_scan else []
            return set(), prev_svcs

        closure_confirmed = False

        if baseline_scan is not None:
            all_old_services = baseline_scan.get("services", [])
            old_udp_services = [p for p in all_old_services if p.get("protocol") == "udp"]
            old_services = [p for p in all_old_services if p.get("protocol", "tcp") == "tcp"]
            prev_ip = baseline_scan.get("ip", "N/A")
            fallback_ip = ip if ip and ip != "N/A" else prev_ip

            old_map = {p['port']: p for p in old_services}
            new_map = {p['port']: p for p in verified_services}

            supposedly_added = set(new_map.keys()) - set(old_map.keys())
            supposedly_removed = set(old_map.keys()) - set(new_map.keys())

            # 1. Targeted Verification + 2-Cycle Hysteresis for supposedly "Removed" (closed) ports
            if supposedly_removed:
                logger.info(f"[Anti-Flap] Verifying {len(supposedly_removed)} suspected closed ports on {target}: {supposedly_removed}")
                # Brief cooldown to let per-second WAF/CDN rate limits clear after Nmap
                await asyncio.sleep(2.0)

                # Check if the hostname still resolves in DNS at all; NXDOMAIN/DNS outage is not a port closure
                resolved_now = await self.resolve_host_ip(target)

                for p_num in sorted(supposedly_removed):
                    old_p_info = old_map[p_num]
                    is_tls = bool(old_p_info.get('is_tls', False))
                    svc_name = old_p_info.get('service', '')

                    is_still_open = await self.verify_single_port(
                        target,
                        p_num,
                        is_tls=is_tls,
                        service_name=svc_name,
                        retries=3,
                        timeout=7.0,
                        fallback_ip=fallback_ip
                    )
                    if is_still_open:
                        logger.info(f"[Anti-Flap] Retained {target}:{p_num} - confirmed STILL OPEN on protocol verification.")
                        retained = dict(old_p_info)
                        retained["miss_count"] = 0
                        retained.pop("pending_close_since", None)
                        verified_services.append(retained)
                        continue

                    # If DNS itself failed to resolve the host, hold baseline rather than firing port closure
                    if not resolved_now:
                        logger.warning(f"[Anti-Flap] Host {target} did not resolve in DNS; holding {target}:{p_num} without closure alert.")
                        verified_services.append(dict(old_p_info))
                        continue

                    # Apply 2-cycle closure hysteresis separated by >= CLOSURE_HYSTERESIS_MIN_SECONDS
                    prev_misses = int(old_p_info.get("miss_count", 0))
                    pending_since_str = old_p_info.get("pending_close_since")
                    elapsed_ok = False
                    if pending_since_str:
                        try:
                            pending_dt = datetime.datetime.fromisoformat(pending_since_str.replace("Z", ""))
                            elapsed_ok = (now_dt - pending_dt).total_seconds() >= CLOSURE_HYSTERESIS_MIN_SECONDS
                        except Exception:
                            elapsed_ok = True

                    if prev_misses < 1 or not elapsed_ok:
                        held = dict(old_p_info)
                        held["miss_count"] = max(1, prev_misses + (1 if elapsed_ok else 0))
                        if not pending_since_str:
                            held["pending_close_since"] = now_iso
                        logger.info(
                            f"[Anti-Flap] Holding {target}:{p_num} in pending-close state "
                            f"(miss_count={held['miss_count']}, since={held['pending_close_since']}) — awaiting next scan cycle to confirm closure."
                        )
                        verified_services.append(held)
                    else:
                        logger.info(f"[Anti-Flap] Confirmed port {target}:{p_num} CLOSED across multiple scan cycles.")
                        closure_confirmed = True

            # 2. Double Protocol Confirmation for supposedly "Added" (newly opened) ports
            if supposedly_added:
                logger.info(f"[Anti-Flap] Verifying {len(supposedly_added)} suspected newly opened ports on {target}: {supposedly_added}")
                for p_num in sorted(supposedly_added):
                    new_p_info = new_map[p_num]
                    is_tls = bool(new_p_info.get('is_tls', False))
                    svc_name = new_p_info.get('service', '')

                    check_1 = await self.verify_single_port(
                        target, p_num, is_tls=is_tls, service_name=svc_name, retries=2, timeout=5.0, fallback_ip=fallback_ip
                    )
                    check_2 = False
                    if check_1:
                        await asyncio.sleep(1.5)
                        check_2 = await self.verify_single_port(
                            target, p_num, is_tls=is_tls, service_name=svc_name, retries=2, timeout=5.0, fallback_ip=fallback_ip
                        )

                    if not (check_1 and check_2):
                        logger.warning(f"[Anti-Flap] Discarded unconfirmed new port {target}:{p_num} - failed dual protocol verification.")
                        verified_services = [s for s in verified_services if s['port'] != p_num]

            verified_services.sort(key=lambda x: x['port'])

            if verified_services or old_services:
                await self.create_port_alert(
                    root_domain,
                    target,
                    old_services,
                    verified_services,
                    historically_known_ports=historically_known_ports
                )

            changed_ports = set()
            for s in verified_services:
                if s['port'] not in old_map:
                    changed_ports.add(s['port'])
                else:
                    prev_s = old_map[s['port']]
                    if (prev_s.get('service'), prev_s.get('software'), prev_s.get('version')) != (
                        s.get('service'), s.get('software'), s.get('version')
                    ):
                        changed_ports.add(s['port'])

            if old_udp_services:
                verified_services = sorted(
                    verified_services + old_udp_services,
                    key=lambda x: (0 if x.get("protocol", "tcp") == "tcp" else 1, x["port"])
                )
        else:
            verified_services.sort(key=lambda x: x['port'])
            changed_ports = {s['port'] for s in verified_services}

        effective_ip = ip if ip and ip != "N/A" else (baseline_scan.get("ip", "N/A") if baseline_scan else "N/A")
        if effective_ip == "N/A":
            resolved_ip = await self.resolve_host_ip(target)
            if resolved_ip:
                effective_ip = resolved_ip

        system_entry = {
            "ip": effective_ip,
            "target": target,
            "services": verified_services,
            "last_scanned": now_iso,
            "closure_confirmed": closure_confirmed or (not verified_services and baseline_scan is None)
        }

        # Keep systems array bounded per target (retain up to 3 previous snapshots for target + all other targets)
        other_systems = [s for s in old_systems if s.get("target") != target]
        prior_target_systems = [s for s in old_systems if s.get("target") == target][-2:]
        updated_systems = other_systems + prior_target_systems + [system_entry]

        await self.domains_col.update_one(
            {"domain": root_domain},
            {"$set": {"systems": updated_systems}}
        )
        return changed_ports, verified_services

    async def process_tasks(self):
        task = await self.get_next_task("scan")

        if not task:
            return

        target = task["target"]
        root_domain = task["root_domain"]
        ws_id = task.get("workspace_id")
        task_id = task["_id"]

        try:
            # 1. Fetch ASN and infrastructure context for cloud-aware port hunting
            domain_doc = await self.domains_col.find_one({"domain": root_domain})
            if not ws_id and domain_doc and domain_doc.get("workspace_id"):
                ws_id = str(domain_doc["workspace_id"])
            sub_asn_org = ""
            sub_ptr = ""
            sub_ip = ""
            if domain_doc:
                subs = (domain_doc.get("infrastructure") or {}).get("subdomains", [])
                for s in subs:
                    if isinstance(s, dict) and s.get("name") == target:
                        sub_asn_org = s.get("as_org", "")
                        sub_ptr = s.get("ptr", "")
                        sub_ip = s.get("ip", "")
                        break
                if not sub_asn_org:
                    sub_asn_org = (domain_doc.get("asn_data") or {}).get("org", "")

            is_cloud = self._is_cloud_host(sub_asn_org, hostname=f"{target} {sub_ptr}", ip=sub_ip)

            # 2. Run standard top 1000 Nmap scan (with task activity heartbeats)
            xml_data, scan_healthy = await self.run_nmap(target, task_id=task_id)

            # Verify we still own this task (abort if reset during host sleep/wake)
            if hasattr(self, "is_task_still_owned") and not await self.is_task_still_owned(task):
                logger.warning(f"[Anti-Flap] Task {task_id} for {target} was reassigned during scan; aborting stale worker write.")
                return

            ip, raw_nmap_services, tcpwrapped_count = self.parse_nmap_xml(xml_data)
            fallback_ip = ip if ip and ip != "N/A" else sub_ip

            # Filter out tcpwrapped / silent SYN-proxy tarpit ports on EVERY scan
            services = await self.filter_unverified_nmap_ports(target, raw_nmap_services, tcpwrapped_count, fallback_ip=fallback_ip)

            # 3. Direct Web Port Verification (strict HTTP/HTTPS status code validation)
            web_probes = await self.check_web_ports(target)
            existing_ports = {s['port'] for s in services}
            for wp in web_probes:
                if wp['port'] not in existing_ports:
                    services.append(wp)
                    existing_ports.add(wp['port'])
                    logger.info(f"[Web Port Fallback] Discovered active web port {target}:{wp['port']} ({wp['service']})")

            # 4. Dynamic Cloud Port Hunting (strict DevOps protocol banner validation)
            if is_cloud:
                cloud_ports_to_check = [p for p in CLOUD_EXTRA_PORTS if p not in existing_ports]
                logger.info(f"[Cloud Port Hunt] Probing {len(cloud_ports_to_check)} targeted DevOps ports for cloud host {target}")
                discovered_cloud_services = await self.scan_cloud_ports(target, cloud_ports_to_check)
                for cs in discovered_cloud_services:
                    services.append(cs)
                    existing_ports.add(cs['port'])
                    logger.warning(f"[Cloud Port Hunt] Confirmed genuine cloud service {target}:{cs['port']} ({cs['service']})")

            if hasattr(self, "touch_task_activity"):
                await self.touch_task_activity(task_id)

            # 5. Harvest TLS certificates & protocol banners BEFORE saving state or raising service alerts
            cert_map: Dict[int, Dict[str, Any]] = {}
            banner_map: Dict[int, str] = {}
            in_scope_sans = []

            if services:
                tls_ports = [
                    s['port'] for s in services
                    if (s.get('is_tls') or s.get('service') in ('https', 'ssl', 'tls', 'ssl/http') or s['port'] in TLS_KNOWN_PORTS)
                    and not isinstance(s.get('tls_cert'), dict)
                ]
                for s in services:
                    if isinstance(s.get('tls_cert'), dict):
                        cert_map[s['port']] = s['tls_cert']

                if tls_ports:
                    cert_tasks = [self.grab_tls_certificate(target, p, root_domain, emit_alerts=True) for p in tls_ports]
                    cert_results = await asyncio.gather(*cert_tasks, return_exceptions=True)
                    for port, cert in zip(tls_ports, cert_results):
                        if isinstance(cert, dict):
                            cert_map[port] = cert
                            logger.info(f"[TLS Cert] {target}:{port} CN={cert.get('subject_cn')} SANs={len(cert.get('sans', []))} expires_in={cert.get('days_until_expiry')}d")

                for cert in cert_map.values():
                    for san in cert.get("sans", []):
                        san_clean = str(san).lstrip("*.").lower().strip()
                        if self.is_in_scope(san_clean, root_domain) and san_clean != target:
                            in_scope_sans.append(san_clean)

                banner_targets = [
                    s for s in services
                    if not s.get("banner") and (
                        s['port'] in BANNER_PROBES
                        or s['port'] in UNAUTHENTICATED_SERVICES
                        or s['port'] in CLOUD_PORT_NAMES
                        or s.get('service') in ('ftp', 'ssh', 'smtp', 'redis', 'http', 'https', 'mysql', 'postgresql', 'domain')
                    )
                ]
                for s in services:
                    if isinstance(s.get("banner"), str) and s["banner"]:
                        banner_map[s["port"]] = s["banner"]

                if banner_targets:
                    banner_tasks = [
                        self.grab_service_banner(target, s['port'], s.get('service', ''), is_tls=bool(s.get('is_tls')))
                        for s in banner_targets
                    ]
                    banner_results = await asyncio.gather(*banner_tasks, return_exceptions=True)
                    for svc, banner in zip(banner_targets, banner_results):
                        if isinstance(banner, str) and banner:
                            banner_map[svc['port']] = banner
                            logger.info(f"[Banner] {target}:{svc['port']} -> {banner[:80]!r}")

                for svc in services:
                    if svc['port'] in cert_map:
                        svc['tls_cert'] = cert_map[svc['port']]
                    if svc['port'] in banner_map:
                        svc['banner'] = banner_map[svc['port']]

            # Re-check task ownership right before mutating DB and raising alerts
            if hasattr(self, "is_task_still_owned") and not await self.is_task_still_owned(task):
                logger.warning(f"[Anti-Flap] Task {task_id} for {target} lost ownership before DB commit; skipping write.")
                return

            # 6. Save scan in systems collection with anti-flap & closure hysteresis verification
            changed_ports, verified_services = await self.update_scan_results_in_db(
                root_domain, target, ip, services or [], scan_healthy=scan_healthy
            )
            services = verified_services

            # 7. Emit Cloud DevOps & Unauthenticated Service alerts ONLY for verified, protocol-confirmed services
            for svc in services:
                if svc.get("miss_count", 0) > 0:
                    continue
                p_num = svc["port"]
                banner = svc.get("banner", "")
                tls_cert = svc.get("tls_cert")

                if p_num in CLOUD_PORT_NAMES or p_num in UNAUTHENTICATED_SERVICES:
                    confirmed_devops, confirmed_unauth = self.validate_devops_service(p_num, banner, tls_cert)

                    if is_cloud and svc.get("is_cloud_extra") and confirmed_devops:
                        await self.create_alert(
                            title=f"Exposed Cloud DevOps Service: {target}:{p_num} ({svc['service']})",
                            description=(
                                f"The cloud infrastructure service '{svc['service']}' on {target}:{p_num} "
                                f"was confirmed active via protocol banner validation on cloud-hosted infrastructure ({sub_asn_org or 'Cloud Provider'})."
                            ),
                            target=target,
                            risk_level="high",
                            details={
                                "port": p_num,
                                "service": svc["service"],
                                "banner": banner[:250],
                                "target": target,
                                "asn_org": sub_asn_org
                            },
                            exploitation_suggestions=[
                                f"Restrict external access to port {p_num} ({svc['service']}) using cloud Security Groups.",
                                "Verify that mutual TLS or strong identity authentication is enforced.",
                                "Ensure internal cluster services are isolated inside private VPC subnets."
                            ],
                            alert_type="cloud_devops_port_exposed",
                            root_domain=root_domain
                        )

                    if p_num in UNAUTHENTICATED_SERVICES and confirmed_unauth:
                        service_label = UNAUTHENTICATED_SERVICES[p_num]
                        await self.create_alert(
                            title=f"Unauthenticated {service_label} Exposed: {target}:{p_num}",
                            description=(
                                f"The service {service_label} on {target}:{p_num} responded with verified service metadata "
                                f"without requiring authentication."
                            ),
                            target=target,
                            risk_level="critical",
                            details={
                                "port": p_num,
                                "service": service_label,
                                "banner": banner[:250],
                                "target": target
                            },
                            exploitation_suggestions=[
                                f"Enable authentication controls on {service_label} ({target}:{p_num}).",
                                f"Restrict external access to port {p_num} via network security group or firewall."
                            ],
                            alert_type="unauthenticated_service_exposed",
                            root_domain=root_domain
                        )

            # 8. Update infrastructure.subdomains (only overwrite open_ports if scan was healthy or found services)
            if scan_healthy or services:
                open_port_numbers = [s['port'] for s in services]
                if target != root_domain:
                    update_fields: Dict[str, Any] = {
                        "infrastructure.subdomains.$.scanned": True,
                        "infrastructure.subdomains.$.open_ports": open_port_numbers,
                        "infrastructure.subdomains.$.last_scanned": datetime.datetime.utcnow().isoformat()
                    }
                    if ip and ip != "N/A":
                        update_fields["infrastructure.subdomains.$.ip"] = ip
                    await self.domains_col.update_one(
                        {"domain": root_domain, "infrastructure.subdomains.name": target},
                        {"$set": update_fields}
                    )

            # 9. Feed SAN-discovered hostnames back into verification queue & trigger downstream web tasks
            for san_host in set(in_scope_sans):
                exists = await self.tasks_col.find_one({
                    "root_domain": root_domain,
                    "target": san_host,
                    "task_type": "verification"
                })
                if not exists:
                    san_task = {
                        "root_domain": root_domain,
                        "target": san_host,
                        "task_type": "verification",
                        "status": "pending",
                        "source": "tls_cert_san",
                        "created_at": datetime.datetime.utcnow()
                    }
                    if ws_id:
                        san_task["workspace_id"] = ws_id
                    await self.tasks_col.insert_one(san_task)
                    logger.info(f"[TLS Cert SAN] Queued verification for {san_host} (discovered in cert SAN on {target})")

            active_services = [s for s in services if s.get("miss_count", 0) == 0]
            if active_services:
                for svc in active_services:
                    is_web = (
                        svc['port'] in [80, 443, 8080, 8443, 3000, 5000, 8000, 8888] or
                        svc.get('service') in ['http', 'https'] or
                        svc.get('is_tls')
                    )
                    if is_web:
                        proto = 'https' if (svc.get('is_tls') or svc['port'] in [443, 8443] or svc.get('service') == 'https') else 'http'

                        exists_dh = await self.tasks_col.find_one({
                            "root_domain": root_domain,
                            "target": target,
                            "port": svc['port'],
                            "task_type": "directory_hunt"
                        })
                        if not exists_dh or svc['port'] in changed_ports:
                            if exists_dh:
                                await self.tasks_col.delete_one({"_id": exists_dh["_id"]})
                            dh_task = {
                                "root_domain": root_domain,
                                "target": target,
                                "protocol": proto,
                                "port": svc['port'],
                                "task_type": "directory_hunt",
                                "status": "pending",
                                "created_at": datetime.datetime.utcnow()
                            }
                            if ws_id:
                                dh_task["workspace_id"] = ws_id
                            await self.tasks_col.insert_one(dh_task)
                            logger.info(f"Queued directory hunt for {target}:{svc['port']}")

                        exists_tf = await self.tasks_col.find_one({
                            "root_domain": root_domain,
                            "target": target,
                            "port": svc['port'],
                            "task_type": "tech_fingerprint"
                        })
                        if not exists_tf:
                            tf_task = {
                                "root_domain": root_domain,
                                "target": target,
                                "protocol": proto,
                                "port": svc['port'],
                                "task_type": "tech_fingerprint",
                                "status": "pending",
                                "created_at": datetime.datetime.utcnow()
                            }
                            if ws_id:
                                tf_task["workspace_id"] = ws_id
                            await self.tasks_col.insert_one(tf_task)
                            logger.info(f"Queued tech fingerprint for {target}:{svc['port']}")

                if target != root_domain:
                    exists_waf = await self.tasks_col.find_one({
                        "root_domain": root_domain,
                        "target": target,
                        "task_type": "waf_detect"
                    })
                    if not exists_waf:
                        waf_task = {
                            "root_domain": root_domain,
                            "target": target,
                            "task_type": "waf_detect",
                            "status": "pending",
                            "created_at": datetime.datetime.utcnow()
                        }
                        if ws_id:
                            waf_task["workspace_id"] = ws_id
                        await self.tasks_col.insert_one(waf_task)

                    exists_lb = await self.tasks_col.find_one({
                        "root_domain": root_domain,
                        "target": target,
                        "task_type": "lb_detect"
                    })
                    if not exists_lb:
                        lb_task = {
                            "root_domain": root_domain,
                            "target": target,
                            "task_type": "lb_detect",
                            "status": "pending",
                            "created_at": datetime.datetime.utcnow()
                        }
                        if ws_id:
                            lb_task["workspace_id"] = ws_id
                        await self.tasks_col.insert_one(lb_task)

            await self.tasks_col.update_one(
                {"_id": task_id},
                {"$set": {"status": "completed", "completed_at": datetime.datetime.utcnow()}}
            )
            logger.info(f"Completed port scan for {target}")
            await self.check_completion(root_domain)

        except Exception as e:
            logger.error(f"Error in port scan for {target}: {e}")
            await self.tasks_col.update_one(
                {"_id": task_id},
                {"$set": {"status": "failed", "error": str(e), "failed_at": datetime.datetime.utcnow()}}
            )

if __name__ == "__main__":
    agent = PortScannerAgent()
    asyncio.run(agent.main_loop())
