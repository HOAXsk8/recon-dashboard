#!/usr/bin/env python3
"""
Parallel Deep Port Scanner (tools/deep_port_scanner.py)
=======================================================
Runs asynchronously alongside the fast reconnaissance pipeline (`pipeline_exempt: True`)
without blocking domain cycle completion or starving primary workers.

Capabilities:
1. Full TCP Sweep (1-65535) with 4-Stage Anti-FP Validation:
   - Stage 0: Pre-flight SYN-proxy / firewall tarpit canary (8 random ephemeral ports).
   - Stage 1: Fast raw SYN (`-sS`) 1-65535 discovery (with `-sT` fallback).
   - Stage 2: Targeted `nmap -sV` service interrogation on candidate ports only.
   - Stage 3: Active TLS/HTTP/binary protocol verification, catch-all DNAT response-hash
              deduplication, and dual-probe confirmation.
2. Smart Top-1000 + Crafted-Payload UDP Scan (No premature host-timeout, Zero `open|filtered` FPs):
   - Stage 0: Async crafted binary protocol sweep (DNS, NTP, SNMPv2c, SNMPv3 EngineID,
              QUIC/HTTP3, IKEv2 VPN, STUN, IPMI RMCP, NetBIOS, MSSQL Browser, SSDP,
              SIP, RPCBind, Memcached UDP, CoAP) with strict binary header validation.
   - Stage 1: Two-phase `nmap -sU --top-ports 1000 --defeat-icmp-ratelimit --open` payload discovery
              followed by targeted `-sV` ONLY on confirmed `udp-response` ports (never wasting `-sV`
              on `open|filtered` ports and never aborting slow hosts via `--host-timeout`).
   - Stage 2: 2-packet replay verification to eliminate stray/spoofed UDP packets.
3. IP-Level Discovery Cache (6h TTL):
   - Reuses raw IP-level 65k TCP / 1k UDP sweeps across subdomains sharing the same IP while
     still running per-hostname HTTP `Host:` and TLS SNI verification.
"""

import asyncio
import datetime
import hashlib
import os
import random
import re
import socket
import struct
import sys
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from base_agent import logger
from port_scanner import (
    CLOUD_EXTRA_PORTS,
    CLOUD_PORT_NAMES,
    TLS_KNOWN_PORTS,
    UNAUTHENTICATED_SERVICES,
    PortScannerAgent,
)

# High-value non-standard TCP ports to probe individually if a firewall SYN-proxy
# makes blind 1-65535 connect sweeps unusable
SYN_PROXY_FALLBACK_TCP_PORTS = sorted(set(CLOUD_EXTRA_PORTS + [
    81, 82, 83, 84, 88, 300, 444, 591, 593, 832, 981, 1010, 1099, 1311,
    1433, 1521, 2082, 2083, 2086, 2087, 2095, 2096, 2222, 2480, 3000, 3001,
    3128, 3306, 3333, 3389, 4200, 4443, 4567, 4711, 4712, 4848, 4993, 5000,
    5104, 5108, 5432, 5601, 5800, 5900, 5984, 5985, 5986, 6000, 6443, 7000,
    7001, 7002, 7070, 7080, 7443, 7474, 8000, 8001, 8008, 8014, 8042, 8069,
    8080, 8081, 8082, 8083, 8086, 8088, 8089, 8090, 8091, 8161, 8181, 8200,
    8222, 8243, 8280, 8281, 8333, 8443, 8444, 8500, 8800, 8834, 8880, 8888,
    8983, 9000, 9001, 9002, 9043, 9060, 9080, 9090, 9091, 9092, 9200, 9443,
    9800, 9981, 9999, 10000, 10250, 10255, 10443, 11211, 12443, 15672, 16080,
    18091, 18092, 19000, 19090, 20720, 27017, 28017, 30000, 50000, 50070,
]))

# Sensitive TCP ports that warrant elevated severity if newly discovered
HIGH_RISK_TCP_PORTS = {
    21, 22, 23, 445, 1433, 1521, 2375, 2376, 2379, 3306, 3389, 4243,
    4848, 5432, 5601, 5900, 5984, 5985, 5986, 6379, 6443, 7001, 8200,
    8500, 9001, 9090, 9200, 10000, 10250, 10255, 11211, 15672, 27017, 50070,
}

# UDP risk classification
CRITICAL_UDP_SERVICES = {"ipmi-rmcp", "snmp-public", "memcached-udp", "tftp"}
HIGH_RISK_UDP_SERVICES = {"snmp", "snmpv3", "mssql-browser", "netbios-ns", "rpcbind", "ssdp", "ike-vpn"}

IP_CACHE_TTL_SECONDS = 6 * 3600  # 6 hours


# ---------------------------------------------------------------------------
# Crafted UDP Protocol Payloads & Strict Response Validators
# ---------------------------------------------------------------------------
def _build_udp_probes(host: str) -> List[Tuple[int, str, bytes, Callable[[bytes], Optional[str]]]]:
    """
    Return list of (port, service_name, request_bytes, validator_fn).
    Each validator_fn inspects raw response bytes and returns a human-readable
    banner string ONLY if strict protocol framing matches, else None.
    """
    probes: List[Tuple[int, str, bytes, Callable[[bytes], Optional[str]]]] = []

    # 1. DNS (53, 5353): Query `version.bind` TXT CHAOS (txn_id = 0x4A2B)
    dns_req = (
        b"\x4a\x2b\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07version\x04bind\x00\x00\x10\x00\x03"
    )
    def _val_dns(data: bytes) -> Optional[str]:
        if len(data) >= 12 and data[:2] == b"\x4a\x2b" and (data[2] & 0x80) != 0:
            rcode = data[3] & 0x0F
            ancount = struct.unpack("!H", data[6:8])[0]
            ra = bool(data[3] & 0x80)
            return f"DNS UDP Responder (rcode={rcode}, answers={ancount}, recursion_available={ra})"
        return None
    probes.append((53, "dns", dns_req, _val_dns))
    probes.append((5353, "mdns", dns_req, _val_dns))

    # 2. NTP (123): Standard 48-byte NTPv3 client request (LI=0, VN=3, Mode=3 -> 0x1B)
    ntp_req = b"\x1b" + (b"\x00" * 47)
    def _val_ntp(data: bytes) -> Optional[str]:
        if len(data) >= 48 and (data[0] & 0x07) in (4, 5) and data[1] <= 16:
            vn = (data[0] >> 3) & 0x07
            stratum = data[1]
            return f"NTPv{vn} Server (stratum={stratum})"
        return None
    probes.append((123, "ntp", ntp_req, _val_ntp))

    # 3. SNMPv2c `public` GetRequest for sysDescr.0 (1.3.6.1.2.1.1.1.0), req-id 0x1A2B3C4D
    snmp_v2_req = bytes.fromhex(
        "302902010104067075626c6963a01c02041a2b3c4d020100020100300e300c06082b060102010101000500"
    )
    def _val_snmp_v2(data: bytes) -> Optional[str]:
        if len(data) >= 20 and data[0] == 0x30 and b"\x1a\x2b\x3c\x4d" in data and b"\xa2" in data:
            printable = "".join(chr(b) if 32 <= b < 127 else " " for b in data[20:])
            clean = re.sub(r"\s+", " ", printable).strip()
            return f"SNMPv2c PUBLIC Community Accessible ({clean[:120]})"
        return None
    probes.append((161, "snmp-public", snmp_v2_req, _val_snmp_v2))
    probes.append((10161, "snmp-public", snmp_v2_req, _val_snmp_v2))

    # 4. SNMPv3 EngineID Discovery (RFC 3414 unauthenticated Report PDU)
    snmp_v3_req = bytes.fromhex(
        "303a020103300f02024a69020300ffe30401040201030410300e0400020100020100040004000400301204000400a00c020237f00201000201003000"
    )
    def _val_snmp_v3(data: bytes) -> Optional[str]:
        # Verify ASN.1 SEQUENCE (0x30), SNMPv3 version (02 01 03), and Report PDU (0xA8) or USM OID
        if len(data) >= 24 and data[0] == 0x30 and data[2:5] == b"\x02\x01\x03" and (b"\xa8" in data or b"\x2b\x06\x01\x06\x03\x0f" in data):
            return f"SNMPv3 Agent Responded with EngineID Report ({len(data)}B)"
        return None
    probes.append((161, "snmpv3", snmp_v3_req, _val_snmp_v3))
    probes.append((10161, "snmpv3", snmp_v3_req, _val_snmp_v3))

    # 5. QUIC / HTTP/3 (443, 8443): RFC 9000 1200-byte padded Initial/Version-Probe packet
    dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08"
    scid = b"\x72\x64\x61\x73\x68\x30\x30\x31"
    # Use reserved version 0x1a2a3a4a to deterministically trigger RFC 9000 Version Negotiation
    quic_hdr = b"\xc0\x1a\x2a\x3a\x4a\x08" + dcid + b"\x08" + scid
    quic_req = quic_hdr + b"\x00" * (1200 - len(quic_hdr))
    def _val_quic(data: bytes) -> Optional[str]:
        if len(data) >= 15 and (data[0] & 0x80) != 0 and scid in data[:40]:
            return f"QUIC / HTTP3 Listener ({len(data)}B Version Negotiation)"
        return None
    probes.append((443, "quic-http3", quic_req, _val_quic))
    probes.append((8443, "quic-http3", quic_req, _val_quic))

    # 6. IKEv2 VPN (500, 4500): IKE_SA_INIT header with deterministic 8-byte Initiator SPI
    init_spi = b"\x52\x44\x41\x53\x48\x49\x4b\x45"
    # Minimal SA + KE + Nonce notification / header probe
    ike_sa_payload = bytes.fromhex(
        "2200002c00000028010100040300000c0100000c800e0080030000080300000203000008020000020000000804000002"
        "2800008800020000" + ("11" * 128) +
        "00000014" + ("22" * 16)
    )
    ike_len = 28 + len(ike_sa_payload)
    ike_req = init_spi + (b"\x00" * 8) + b"\x21\x20\x22\x08\x00\x00\x00\x00" + struct.pack("!I", ike_len) + ike_sa_payload
    def _val_ike(data: bytes) -> Optional[str]:
        if len(data) >= 28 and data[:8] == init_spi and data[17] in (0x10, 0x20):
            ver = "IKEv2" if data[17] == 0x20 else "IKEv1"
            return f"{ver} IPsec VPN Responder ({len(data)}B)"
        return None
    probes.append((500, "ike-vpn", ike_req, _val_ike))

    # NAT-T IKE on 4500 uses 4-byte non-ESP marker prefix (0x00000000)
    natt_req = b"\x00\x00\x00\x00" + ike_req
    def _val_ike_natt(data: bytes) -> Optional[str]:
        payload = data[4:] if data.startswith(b"\x00\x00\x00\x00") else data
        if len(payload) >= 28 and payload[:8] == init_spi:
            return f"IPsec NAT-T IKE Responder ({len(data)}B)"
        return None
    probes.append((4500, "ike-vpn", natt_req, _val_ike_natt))

    # 7. STUN / WebRTC (3478, 3479, 19302): RFC 5389 Binding Request
    stun_txn = b"\x72\x64\x61\x73\x68\x5f\x73\x74\x75\x6e\x30\x31"
    stun_req = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + stun_txn
    def _val_stun(data: bytes) -> Optional[str]:
        if len(data) >= 20 and data[:2] == b"\x01\x01" and data[4:8] == b"\x21\x12\xa4\x42" and data[8:20] == stun_txn:
            return f"STUN Server Binding Response ({len(data)}B)"
        return None
    for stun_port in (3478, 3479, 19302):
        probes.append((stun_port, "stun", stun_req, _val_stun))

    # 8. IPMI RMCP (623): ASF Presence Ping
    ipmi_req = b"\x06\x00\xff\x06\x00\x00\x11\xbe\x80\x00\x00\x00"
    def _val_ipmi(data: bytes) -> Optional[str]:
        if len(data) >= 16 and data[:4] == b"\x06\x00\xff\x06" and data[4:8] == b"\x00\x00\x11\xbe" and data[8] == 0x40:
            return f"IPMI v1.5/2.0 BMC RMCP ASF Pong ({len(data)}B)"
        return None
    probes.append((623, "ipmi-rmcp", ipmi_req, _val_ipmi))

    # 9. NetBIOS Name Service (137): NBSTAT wildcard query (txn_id = 0x5244)
    nbns_req = (
        b"\x52\x44\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    )
    def _val_nbns(data: bytes) -> Optional[str]:
        if len(data) >= 56 and data[:2] == b"\x52\x44" and (data[2] & 0x80) != 0:
            return f"NetBIOS Name Service NBSTAT Responder ({len(data)}B)"
        return None
    probes.append((137, "netbios-ns", nbns_req, _val_nbns))

    # 10. MSSQL Browser Service (1434): CLNT_UCAST_EX (0x02)
    def _val_mssql(data: bytes) -> Optional[str]:
        if len(data) >= 10 and data[0] == 0x05 and b"ServerName;" in data:
            txt = data[3:].decode("latin1", errors="ignore")
            return f"MSSQL Browser ({txt[:150]})"
        return None
    probes.append((1434, "mssql-browser", b"\x02", _val_mssql))

    # 11. SSDP / UPnP (1900): M-SEARCH discovery
    ssdp_req = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"Host: 239.255.255.250:1900\r\n"
        b"MAN: \"ssdp:discover\"\r\n"
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    def _val_ssdp(data: bytes) -> Optional[str]:
        txt = data.decode("latin1", errors="ignore")
        if txt.upper().startswith("HTTP/1.") and ("USN:" in txt.upper() or "ST:" in txt.upper()):
            first_lines = " | ".join(line.strip() for line in txt.splitlines()[:4] if line.strip())
            return f"SSDP/UPnP ({first_lines[:160]})"
        return None
    probes.append((1900, "ssdp", ssdp_req, _val_ssdp))

    # 12. SIP (5060): RFC 3261 OPTIONS probe
    sip_branch = "z9hG4bKrdash7721"
    sip_req = (
        f"OPTIONS sip:nm@{host} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP 127.0.0.1:5060;branch={sip_branch};rport\r\n"
        f"From: <sip:nm@127.0.0.1>;tag=rdash01\r\n"
        f"To: <sip:nm@{host}>\r\n"
        f"Call-ID: rdash-sip-check@{host}\r\n"
        f"CSeq: 1 OPTIONS\r\n"
        f"Max-Forwards: 70\r\n"
        f"Content-Length: 0\r\n\r\n"
    ).encode()
    def _val_sip(data: bytes) -> Optional[str]:
        txt = data.decode("latin1", errors="ignore")
        if txt.startswith("SIP/2.0 ") and "CSeq:" in txt:
            status_line = txt.splitlines()[0].strip()
            return f"SIP ({status_line})"
        return None
    probes.append((5060, "sip", sip_req, _val_sip))

    # 13. SunRPC / Portmapper (111): RPC v2 NULL Call (xid = 0x72646173)
    rpc_req = struct.pack("!IIIIIIIIII", 0x72646173, 0, 2, 100000, 2, 0, 0, 0, 0, 0)
    def _val_rpc(data: bytes) -> Optional[str]:
        if len(data) >= 24 and data[:4] == b"\x72\x64\x61\x73" and data[4:8] == b"\x00\x00\x00\x01":
            return f"SunRPC Portmapper / rpcbind ({len(data)}B)"
        return None
    probes.append((111, "rpcbind", rpc_req, _val_rpc))

    # 14. Memcached UDP (11211): 8-byte UDP header + `version\r\n`
    memc_req = b"\x52\x44\x00\x00\x00\x01\x00\x00version\r\n"
    def _val_memc(data: bytes) -> Optional[str]:
        if len(data) >= 12 and data[:2] == b"\x52\x44" and b"VERSION " in data:
            ver = data[8:].decode("latin1", errors="ignore").strip()
            return f"Memcached UDP ({ver[:80]})"
        return None
    probes.append((11211, "memcached-udp", memc_req, _val_memc))

    # 15. CoAP (5683): Confirmable GET /.well-known/core (msg_id = 0x5244)
    coap_req = b"\x40\x01\x52\x44\xbb.well-known\x04core"
    def _val_coap(data: bytes) -> Optional[str]:
        if len(data) >= 4 and ((data[0] >> 6) & 0x03) == 1 and data[2:4] == b"\x52\x44":
            return f"CoAP IoT Endpoint ({len(data)}B)"
        return None
    probes.append((5683, "coap", coap_req, _val_coap))

    return probes


class _SingleUDPClient(asyncio.DatagramProtocol):
    def __init__(self):
        self.future: asyncio.Future = asyncio.get_event_loop().create_future()

    def datagram_received(self, data: bytes, addr: Any):
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception):
        if not self.future.done():
            self.future.set_exception(exc)

    def connection_lost(self, exc: Optional[Exception]):
        if exc and not self.future.done():
            self.future.set_exception(exc)


class DeepPortScannerAgent(PortScannerAgent):
    def __init__(self):
        super().__init__()
        # Re-initialize agent identity so heartbeats register as a separate engine
        instance_id = os.getenv("INSTANCE_ID", "").strip()
        if instance_id:
            self.agent_key = f"deep_port_scanner_{instance_id}"
            self.agent_name = f"Deep Port Scanner #{instance_id}"
        else:
            self.agent_key = "deep_port_scanner"
            self.agent_name = "Deep Port Scanner"
        self.ip_cache_col = self.db["deep_scan_ip_cache"]

    async def send_udp_probe(self, ip: str, port: int, payload: bytes, timeout: float = 2.2) -> Optional[bytes]:
        """Send a single UDP datagram to `(ip, port)` and return response bytes (or None on timeout/ICMP error)."""
        loop = asyncio.get_event_loop()
        transport = None
        try:
            transport, protocol = await loop.create_datagram_endpoint(
                _SingleUDPClient,
                remote_addr=(ip, port)
            )
            transport.sendto(payload)
            return await asyncio.wait_for(protocol.future, timeout=timeout)
        except Exception:
            return None
        finally:
            if transport is not None:
                transport.close()

    # ------------------------------------------------------------------
    # Full TCP (1-65535) Multi-Stage Validation Pipeline
    # ------------------------------------------------------------------
    async def check_tcp_syn_proxy_canary(self, ip: str) -> Tuple[bool, int]:
        """
        Stage 0: Probe 8 unallocated ephemeral ports concurrently.
        If >= 5 accept TCP handshakes while sending 0 bytes, a middlebox/firewall
        SYN-proxy is spoofing SYN-ACK across all ports.
        """
        canary_ports = random.sample(range(49200, 64900), 8)

        async def _probe_canary(p: int) -> bool:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, p), timeout=2.2)
                try:
                    data = await asyncio.wait_for(reader.read(64), timeout=1.0)
                except asyncio.TimeoutError:
                    data = b""
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                # Connected with 0 banner bytes on a random high port -> SYN-proxy signature
                return len(data) == 0
            except Exception:
                return False

        results = await asyncio.gather(*(_probe_canary(p) for p in canary_ports))
        hits = sum(1 for r in results if r)
        return hits >= 5, hits

    async def discover_full_tcp_candidates(self, ip: str, task_id=None) -> Tuple[List[int], bool]:
        """
        Stage 1: Sweep all 65,535 TCP ports using fast raw SYN (`-sS`) with `-sT` fallback.
        Returns `(candidate_ports, scan_healthy)`.
        """
        heartbeat_stop = asyncio.Event()

        async def _keep_alive():
            while not heartbeat_stop.is_set():
                try:
                    await asyncio.wait_for(heartbeat_stop.wait(), timeout=25.0)
                except asyncio.TimeoutError:
                    if task_id:
                        await self.touch_task_activity(task_id)

        hb_task = asyncio.create_task(_keep_alive())
        try:
            for scan_flag, min_r, max_r in [("-sS", "500", "1200"), ("-sT", "350", "800")]:
                cmd = [
                    "nmap", scan_flag, "-Pn", "-n", "-p", "1-65535", "--open",
                    "--min-rate", min_r,
                    "--max-rate", max_r,
                    "--max-retries", "2",
                    "--max-rtt-timeout", "1200ms",
                    ip, "-oX", "-"
                ]
                try:
                    stdout, stderr = await self.run_command(cmd, timeout=7200)
                    if stderr and ("root privileges" in stderr.lower() or "operation not permitted" in stderr.lower()):
                        continue
                    if not stdout or "<nmaprun" not in stdout:
                        continue
                    ports: List[int] = []
                    root = ET.fromstring(stdout)
                    for port_el in root.findall(".//port"):
                        st = port_el.find("state")
                        if st is not None and st.get("state") == "open":
                            ports.append(int(port_el.get("portid")))
                    return sorted(set(ports)), True
                except Exception as e:
                    logger.warning(f"[Deep TCP] Stage 1 ({scan_flag}) error on {ip}: {e}")
            return [], False
        finally:
            heartbeat_stop.set()
            hb_task.cancel()

    async def interrogate_tcp_candidates(self, target: str, candidate_ports: List[int], fallback_ip: str, task_id=None) -> List[Dict[str, Any]]:
        """
        Stage 2: Run targeted `nmap -sV` ONLY against discovered candidate TCP ports,
        discarding `tcpwrapped` and unverified table-guessed ports.
        """
        if not candidate_ports:
            return []

        # Cap batch size if a firewall burst returned > 200 ports
        if len(candidate_ports) > 200:
            logger.warning(f"[Deep TCP] {target} returned {len(candidate_ports)} raw open ports; sampling for tarpit check.")
            sample = random.sample(candidate_ports, 12)
            live_sample = 0
            for sp in sample:
                if await self.verify_single_port(target, sp, retries=1, timeout=3.0, fallback_ip=fallback_ip):
                    live_sample += 1
            if live_sample < 3:
                logger.warning(f"[Deep TCP] Confirmed mid-scan tarpit on {target} ({live_sample}/12 sample valid). Falling back to targeted port list.")
                candidate_ports = [p for p in candidate_ports if p in set(SYN_PROXY_FALLBACK_TCP_PORTS) or p in (80, 443)]
                if not candidate_ports:
                    return []

        port_spec = ",".join(str(p) for p in sorted(set(candidate_ports))[:250])
        cmd = [
            "nmap", "-sT", "-Pn", "-sV", "--version-intensity", "6",
            "-p", port_spec,
            "--max-retries", "2",
            target, "-oX", "-"
        ]

        if task_id:
            await self.touch_task_activity(task_id)

        try:
            stdout, _ = await self.run_command(cmd, timeout=1800)
            _, svcs, tcpwrapped_cnt = self.parse_nmap_xml(stdout)
            return await self.filter_unverified_nmap_ports(target, svcs, tcpwrapped_cnt, fallback_ip=fallback_ip)
        except Exception as e:
            logger.warning(f"[Deep TCP] Stage 2 -sV failed on {target}: {e}")
            return []

    async def deduplicate_dnat_ports(
        self,
        target: str,
        services: List[Dict[str, Any]],
        fallback_ip: str
    ) -> Tuple[List[Dict[str, Any]], List[int]]:
        """
        Stage 3A: Detect catch-all port-forwarding (DNAT) rules where >= 5 high ports
        serve the exact same HTTP status, headers, and body hash.
        Returns `(deduped_services, collapsed_ports)`.
        """
        if len(services) < 6:
            return services, []

        import httpx
        sig_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        non_http_services: List[Dict[str, Any]] = []

        sem = asyncio.Semaphore(8)

        async def _fingerprint_svc(svc: Dict[str, Any]):
            p = svc["port"]
            is_tls = bool(svc.get("is_tls")) or p in TLS_KNOWN_PORTS or svc.get("service") in ("https", "ssl", "tls")
            is_http_candidate = is_tls or svc.get("service") in ("http", "https", "http-alt", "http-proxy") or p >= 1024
            if not is_http_candidate:
                non_http_services.append(svc)
                return

            async with sem:
                scheme = "https" if is_tls else "http"
                dial = fallback_ip if fallback_ip and fallback_ip != "N/A" else target
                try:
                    transport = httpx.AsyncHTTPTransport(local_address="0.0.0.0", verify=False)
                    async with httpx.AsyncClient(transport=transport, timeout=4.0, follow_redirects=False) as client:
                        r = await client.get(
                            f"{scheme}://{dial}:{p}/",
                            headers={"Host": target, "User-Agent": self.user_agent, "Connection": "close"}
                        )
                        body_hash = hashlib.sha256(r.content[:2048]).hexdigest()[:16]
                        server_hdr = (r.headers.get("server") or "").lower().strip()
                        loc_hdr = re.sub(r":\d+", "", (r.headers.get("location") or "").lower())
                        sig = f"{r.status_code}|{server_hdr}|{loc_hdr}|{body_hash}"
                        sig_groups[sig].append(svc)
                        return
                except Exception:
                    non_http_services.append(svc)

        await asyncio.gather(*(_fingerprint_svc(s) for s in services))

        retained: List[Dict[str, Any]] = list(non_http_services)
        collapsed_ports: List[int] = []

        for sig, group in sig_groups.items():
            group.sort(key=lambda x: x["port"])
            high_ports = [s for s in group if s["port"] > 1024 and s["port"] not in (8080, 8443)]
            if len(high_ports) >= 5:
                # Keep standard ports (<=1024 or 8080/8443) + at most 1 representative high port
                std = [s for s in group if s not in high_ports]
                if std:
                    retained.extend(std)
                    collapsed_ports.extend(s["port"] for s in high_ports)
                else:
                    retained.append(high_ports[0])
                    collapsed_ports.extend(s["port"] for s in high_ports[1:])
                logger.warning(
                    f"[Deep TCP] Collapsed {len(collapsed_ports)} identical DNAT port-forwarded ports on {target} (sig={sig})."
                )
            else:
                retained.extend(group)

        retained.sort(key=lambda x: x["port"])
        return retained, sorted(collapsed_ports)

    # ------------------------------------------------------------------
    # Smart Top-1000 + Crafted-Payload UDP Pipeline (~3 mins max)
    # ------------------------------------------------------------------
    async def scan_verified_udp(self, target: str, ip: str, task_id=None) -> List[Dict[str, Any]]:
        """
        Execute crafted binary UDP protocol probes + tuned Nmap top-1000 payload UDP scan.
        Strictly rejects `open|filtered` and requires 2-packet confirmation on every finding.
        """
        confirmed_udp: Dict[int, Dict[str, Any]] = {}
        probes = _build_udp_probes(target)

        # Stage 1A: Fast async crafted binary protocol probes (with 2-packet replay verification)
        sem = asyncio.Semaphore(10)

        async def _run_crafted(port: int, svc_name: str, req_bytes: bytes, validator: Callable[[bytes], Optional[str]]):
            async with sem:
                resp1 = await self.send_udp_probe(ip, port, req_bytes, timeout=2.2)
                if not resp1:
                    return
                banner1 = validator(resp1)
                if not banner1:
                    return
                # Replay second packet after short pause to guarantee deterministic, non-spoofed service
                await asyncio.sleep(0.8)
                resp2 = await self.send_udp_probe(ip, port, req_bytes, timeout=2.5)
                banner2 = validator(resp2) if resp2 else None
                if not banner2:
                    return

                # Prefer higher-specificity SNMPv2c public match over generic SNMPv3 report on same port
                existing = confirmed_udp.get(port)
                if existing and existing.get("service") == "snmp-public":
                    return

                confirmed_udp[port] = {
                    "port": port,
                    "protocol": "udp",
                    "service": svc_name,
                    "software": "",
                    "version": "",
                    "is_tls": port in (443, 8443),
                    "banner": banner2[:300],
                    "discovery_source": "deep_scan",
                    "protocol_confirmed": True,
                }
                logger.info(f"[Deep UDP] Verified {target}:{port}/udp ({svc_name}) -> {banner2[:80]}")

        await asyncio.gather(*(_run_crafted(p, name, req, val) for p, name, req, val in probes))

        if task_id:
            await self.touch_task_activity(task_id)

        # Stage 1B: Two-phase Nmap top-1000 UDP scan (no --host-timeout cap so slow hosts never abort!)
        # Phase 1: Payload discovery WITHOUT -sV so Nmap never stalls probing 1000 open|filtered ports
        # Phase 2: Targeted -sV ONLY on ports that actually returned a UDP packet (state == "open")
        heartbeat_stop = asyncio.Event()

        async def _keep_alive():
            while not heartbeat_stop.is_set():
                try:
                    await asyncio.wait_for(heartbeat_stop.wait(), timeout=25.0)
                except asyncio.TimeoutError:
                    if task_id:
                        await self.touch_task_activity(task_id)

        hb_task = asyncio.create_task(_keep_alive())
        try:
            discover_cmd = [
                "nmap", "-sU", "-Pn", "-n", "--top-ports", "1000",
                "--defeat-icmp-ratelimit", "--open",
                "--min-rate", "300",
                "--max-rate", "850",
                "--max-retries", "2",
                ip, "-oX", "-"
            ]
            stdout, _ = await self.run_command(discover_cmd, timeout=3600)
            nmap_open_udp_ports: List[int] = []

            if stdout and "<nmaprun" in stdout:
                root = ET.fromstring(stdout)
                for port_el in root.findall(".//port"):
                    if port_el.get("protocol") != "udp":
                        continue
                    p_num = int(port_el.get("portid"))
                    if p_num in confirmed_udp:
                        continue
                    st = port_el.find("state")
                    # GOLDEN RULE: strictly require state == "open" AND reason containing "response"
                    # NEVER accept "open|filtered"!
                    if st is not None and st.get("state") == "open" and "response" in (st.get("reason") or "").lower():
                        nmap_open_udp_ports.append(p_num)

            if nmap_open_udp_ports:
                port_spec = ",".join(str(p) for p in sorted(set(nmap_open_udp_ports)))
                sv_cmd = [
                    "nmap", "-sU", "-Pn", "-n", "-sV", "--version-intensity", "5",
                    "-p", port_spec,
                    "--max-retries", "2",
                    ip, "-oX", "-"
                ]
                sv_stdout, _ = await self.run_command(sv_cmd, timeout=1800)
                if sv_stdout and "<nmaprun" in sv_stdout:
                    sv_root = ET.fromstring(sv_stdout)
                    for port_el in sv_root.findall(".//port"):
                        if port_el.get("protocol") != "udp":
                            continue
                        p_num = int(port_el.get("portid"))
                        if p_num in confirmed_udp:
                            continue

                        st = port_el.find("state")
                        if st is None or st.get("state") != "open":
                            continue

                        svc_el = port_el.find("service")
                        svc_name = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
                        method = svc_el.get("method", "table") if svc_el is not None else "table"
                        product = svc_el.get("product", "") if svc_el is not None else ""
                        version = svc_el.get("version", "") if svc_el is not None else ""

                        if svc_name in ("tcpwrapped", "filtered", "closed"):
                            continue

                        verified_banner = f"{product} {version}".strip()
                        if method != "probed" and not product:
                            r1 = await self.send_udp_probe(ip, p_num, b"\r\n", timeout=2.5)
                            await asyncio.sleep(0.8)
                            r2 = await self.send_udp_probe(ip, p_num, b"\r\n", timeout=2.5)
                            if not (r1 and r2):
                                continue
                            verified_banner = r2.decode("utf-8", errors="replace").strip()[:200]

                        confirmed_udp[p_num] = {
                            "port": p_num,
                            "protocol": "udp",
                            "service": svc_name,
                            "software": product,
                            "version": version,
                            "is_tls": False,
                            "banner": verified_banner[:300],
                            "discovery_source": "deep_scan",
                            "protocol_confirmed": True,
                        }
                        logger.info(f"[Deep UDP] Nmap payload verified {target}:{p_num}/udp ({svc_name} {verified_banner[:60]})")
        except Exception as e:
            logger.warning(f"[Deep UDP] Nmap top-1000 UDP stage warning on {target} ({ip}): {e}")
        finally:
            heartbeat_stop.set()
            hb_task.cancel()

        return sorted(confirmed_udp.values(), key=lambda x: x["port"])

    # ------------------------------------------------------------------
    # IP-Level Discovery Cache + Per-Host Verification & Persistence
    # ------------------------------------------------------------------
    async def get_cached_ip_discovery(self, ip: str) -> Optional[Dict[str, Any]]:
        if not ip or ip == "N/A":
            return None
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(seconds=IP_CACHE_TTL_SECONDS)
        return await self.ip_cache_col.find_one({"ip": ip, "scanned_at": {"$gte": cutoff}})

    async def save_ip_discovery_cache(
        self,
        ip: str,
        syn_proxy: bool,
        candidate_tcp_ports: List[int],
        udp_services: List[Dict[str, Any]]
    ):
        if not ip or ip == "N/A":
            return
        await self.ip_cache_col.update_one(
            {"ip": ip},
            {"$set": {
                "ip": ip,
                "syn_proxy_detected": syn_proxy,
                "candidate_tcp_ports": candidate_tcp_ports,
                "udp_services": udp_services,
                "scanned_at": datetime.datetime.utcnow(),
            }},
            upsert=True,
        )

    async def process_tasks(self):
        task = await self.get_next_task("deep_port_scan")
        if not task:
            return

        target = task["target"]
        root_domain = task["root_domain"]
        ws_id = task.get("workspace_id")
        task_id = task["_id"]
        t_start = time.time()

        try:
            resolved_ip = await self.resolve_host_ip(target)
            if not resolved_ip:
                logger.info(f"[Deep Scan] Skipping {target} — hostname does not resolve in DNS.")
                await self.tasks_col.update_one(
                    {"_id": task_id},
                    {"$set": {"status": "completed", "completed_at": datetime.datetime.utcnow(), "note": "dns_unresolved"}}
                )
                return

            logger.info(f"[Deep Scan] Starting parallel Full TCP (1-65535) + Smart UDP scan on {target} ({resolved_ip})")

            cached = await self.get_cached_ip_discovery(resolved_ip)
            used_ip_cache = False

            if cached is not None:
                used_ip_cache = True
                syn_proxy = bool(cached.get("syn_proxy_detected", False))
                candidate_tcp_ports = list(cached.get("candidate_tcp_ports") or [])
                verified_udp = [dict(u) for u in (cached.get("udp_services") or [])]
                logger.info(
                    f"[Deep Scan] Reusing recent IP discovery cache for {target} ({resolved_ip}): "
                    f"{len(candidate_tcp_ports)} TCP candidates, {len(verified_udp)} UDP services."
                )
            else:
                # 1. Pre-flight SYN-proxy canary
                syn_proxy, canary_hits = await self.check_tcp_syn_proxy_canary(resolved_ip)
                if syn_proxy:
                    logger.warning(
                        f"[Deep TCP] Firewall SYN-proxy detected on {target} ({resolved_ip}, {canary_hits}/8 random ports accepted TCP). "
                        f"Using strict protocol-verified port set instead of blind 65k connect."
                    )
                    candidate_tcp_ports = list(SYN_PROXY_FALLBACK_TCP_PORTS)
                else:
                    candidate_tcp_ports, tcp_ok = await self.discover_full_tcp_candidates(resolved_ip, task_id=task_id)
                    if not tcp_ok:
                        candidate_tcp_ports = list(SYN_PROXY_FALLBACK_TCP_PORTS)

                if not await self.is_task_still_owned(task):
                    logger.warning(f"[Deep Scan] Task {task_id} for {target} reassigned; aborting.")
                    return

                # 2. Smart Top-1000 + Crafted-Payload UDP scan
                verified_udp = await self.scan_verified_udp(target, resolved_ip, task_id=task_id)

                await self.save_ip_discovery_cache(resolved_ip, syn_proxy, candidate_tcp_ports, verified_udp)

            # 3. Per-hostname TCP service interrogation, DNAT deduplication, & dual confirmation
            probed_tcp = await self.interrogate_tcp_candidates(target, candidate_tcp_ports, fallback_ip=resolved_ip, task_id=task_id)
            deduped_tcp, collapsed_dnat_ports = await self.deduplicate_dnat_ports(target, probed_tcp, fallback_ip=resolved_ip)

            # Fetch current domain baseline to identify genuinely new ports vs already-known ports
            domain_doc = await self.domains_col.find_one({"domain": root_domain})
            if not ws_id and domain_doc and domain_doc.get("workspace_id"):
                ws_id = str(domain_doc["workspace_id"])

            old_systems = (domain_doc.get("systems") or []) if domain_doc else []
            baseline_scan, _ = self._select_valid_baseline(old_systems, target)
            existing_services = baseline_scan.get("services", []) if baseline_scan else []
            existing_tcp_map = {s["port"]: s for s in existing_services if s.get("protocol", "tcp") == "tcp"}
            existing_udp_ports: Set[int] = {s["port"] for s in existing_services if s.get("protocol") == "udp"}

            confirmed_new_tcp: List[Dict[str, Any]] = []
            merged_tcp_map: Dict[int, Dict[str, Any]] = dict(existing_tcp_map)

            for svc in deduped_tcp:
                p_num = svc["port"]
                if p_num in merged_tcp_map:
                    continue

                # Dual protocol confirmation for newly discovered TCP port
                is_tls = bool(svc.get("is_tls"))
                svc_name = svc.get("service", "")
                c1 = await self.verify_single_port(target, p_num, is_tls=is_tls, service_name=svc_name, retries=2, timeout=5.0, fallback_ip=resolved_ip)
                c2 = False
                if c1:
                    await asyncio.sleep(1.5)
                    c2 = await self.verify_single_port(target, p_num, is_tls=is_tls, service_name=svc_name, retries=2, timeout=5.0, fallback_ip=resolved_ip)
                if not (c1 and c2):
                    continue

                # Enrich TLS cert & banner
                if is_tls or p_num in TLS_KNOWN_PORTS:
                    cert = await self.grab_tls_certificate(target, p_num, root_domain=root_domain, emit_alerts=True, connect_target=resolved_ip)
                    if cert:
                        svc["tls_cert"] = cert
                banner = await self.grab_service_banner(target, p_num, svc_name, is_tls=is_tls)
                if banner:
                    svc["banner"] = banner

                # If port is in CLOUD_PORT_NAMES, ensure DevOps banner matches before labelling it as that DevOps service
                if p_num in CLOUD_PORT_NAMES:
                    ok_devops, _ = self.validate_devops_service(p_num, svc.get("banner"), svc.get("tls_cert"))
                    if not ok_devops and svc.get("service") not in ("http", "https"):
                        continue

                svc["discovery_source"] = "deep_scan"
                svc["miss_count"] = 0
                merged_tcp_map[p_num] = svc
                confirmed_new_tcp.append(svc)

            if not await self.is_task_still_owned(task):
                logger.warning(f"[Deep Scan] Task {task_id} lost ownership prior to DB save; skipping.")
                return

            # Merge existing + newly confirmed TCP + verified UDP into systems
            final_tcp_list = sorted(merged_tcp_map.values(), key=lambda x: x["port"])
            final_services = final_tcp_list + verified_udp

            now_iso = datetime.datetime.utcnow().isoformat()
            duration_sec = round(time.time() - t_start, 1)

            # Re-read latest domain_doc right before atomic update so we don't clobber concurrent fast-pipeline updates
            fresh_doc = await self.domains_col.find_one({"domain": root_domain}, {"systems": 1, "deep_port_scans": 1})
            curr_systems = (fresh_doc.get("systems") or []) if fresh_doc else []
            other_sys = [s for s in curr_systems if s.get("target") != target]
            target_sys = [s for s in curr_systems if s.get("target") == target]

            if target_sys:
                latest_entry = dict(target_sys[-1])
                latest_entry["ip"] = resolved_ip
                latest_entry["services"] = final_services
                latest_entry["last_deep_scanned"] = now_iso
                updated_systems = other_sys + target_sys[:-1][-2:] + [latest_entry]
            else:
                updated_systems = other_sys + [{
                    "ip": resolved_ip,
                    "target": target,
                    "services": final_services,
                    "last_scanned": now_iso,
                    "last_deep_scanned": now_iso,
                    "closure_confirmed": not bool(final_services),
                }]

            deep_summary = {
                "target": target,
                "ip": resolved_ip,
                "scanned_at": now_iso,
                "duration_sec": duration_sec,
                "used_ip_cache": used_ip_cache,
                "syn_proxy_detected": syn_proxy,
                "dnat_collapsed_ports": collapsed_dnat_ports[:50],
                "dnat_collapsed_count": len(collapsed_dnat_ports),
                "tcp_open_ports": [s["port"] for s in final_tcp_list],
                "new_tcp_ports": [s["port"] for s in confirmed_new_tcp],
                "udp_open_ports": [u["port"] for u in verified_udp],
            }

            prior_deep = [d for d in ((fresh_doc or {}).get("deep_port_scans") or []) if d.get("target") != target][-99:]
            await self.domains_col.update_one(
                {"domain": root_domain},
                {"$set": {
                    "systems": updated_systems,
                    "deep_port_scans": prior_deep + [deep_summary],
                }}
            )

            if target != root_domain and final_services:
                await self.domains_col.update_one(
                    {"domain": root_domain, "infrastructure.subdomains.name": target},
                    {"$set": {
                        "infrastructure.subdomains.$.open_ports": [s["port"] for s in final_services],
                        "infrastructure.subdomains.$.ip": resolved_ip,
                    }}
                )

            # 4. Raise High-Confidence Alerts for Newly Discovered Non-Standard TCP Ports & Exposed UDP Services
            non_std_new_tcp = [s for s in confirmed_new_tcp if s["port"] not in (80, 443)]
            if non_std_new_tcp:
                port_labels = [f"{s['port']}/tcp ({s.get('service') or 'unknown'})" for s in non_std_new_tcp]
                is_high = any(s["port"] in HIGH_RISK_TCP_PORTS for s in non_std_new_tcp)
                await self.create_alert(
                    title=f"Deep Scan Non-Standard TCP Port(s) Exposed: {target}",
                    description=f"Verified non-standard TCP port(s) discovered via full 1-65535 scan: {', '.join(port_labels[:10])}",
                    target=target,
                    risk_level="high" if is_high else "medium",
                    details={
                        "target": target,
                        "ip": resolved_ip,
                        "discovered_ports": [
                            {
                                "port": s["port"],
                                "service": s.get("service"),
                                "software": s.get("software"),
                                "version": s.get("version"),
                                "banner": (s.get("banner") or "")[:200],
                            }
                            for s in non_std_new_tcp
                        ],
                        "dnat_collapsed_count": len(collapsed_dnat_ports),
                    },
                    exploitation_suggestions=[
                        "Inspect banners, HTTP responses, and TLS certificates on non-standard ports for administrative interfaces or staging services.",
                        "Verify firewall ingress rules restrict non-standard management/application ports to authorized networks.",
                    ],
                    extra_key=",".join(str(s["port"]) for s in non_std_new_tcp),
                    alert_type="deep_scan_port_discovered",
                    root_domain=root_domain,
                )

                #Also check if any newly found port is an unauthenticated sensitive service
                for s in non_std_new_tcp:
                    if s["port"] in UNAUTHENTICATED_SERVICES:
                        _, is_unauth = self.validate_devops_service(s["port"], s.get("banner"), s.get("tls_cert"))
                        if is_unauth:
                            label = UNAUTHENTICATED_SERVICES[s["port"]]
                            await self.create_alert(
                                title=f"Unauthenticated {label} Exposed: {target}:{s['port']}",
                                description=f"The service {label} on {target}:{s['port']} responded with verified metadata without authentication.",
                                target=target,
                                risk_level="critical",
                                details={"port": s["port"], "service": label, "banner": (s.get("banner") or "")[:250], "target": target},
                                exploitation_suggestions=[
                                    f"Enable authentication on {label} ({target}:{s['port']}).",
                                    f"Restrict external access to port {s['port']} via firewall.",
                                ],
                                alert_type="unauthenticated_service_exposed",
                                root_domain=root_domain,
                            )

                # Queue downstream directory_hunt & tech_fingerprint for newly discovered HTTP/HTTPS high ports
                for s in non_std_new_tcp:
                    if s.get("service") in ("http", "https", "http-alt", "http-proxy") or s.get("is_tls"):
                        proto = "https" if (s.get("is_tls") or s.get("service") == "https") else "http"
                        for t_type in ("directory_hunt", "tech_fingerprint"):
                            exists_t = await self.tasks_col.find_one({
                                "root_domain": root_domain, "target": target, "port": s["port"], "task_type": t_type
                            })
                            if not exists_t:
                                doc_t = {
                                    "root_domain": root_domain,
                                    "target": target,
                                    "protocol": proto,
                                    "port": s["port"],
                                    "task_type": t_type,
                                    "status": "pending",
                                    "created_at": datetime.datetime.utcnow(),
                                }
                                if ws_id:
                                    doc_t["workspace_id"] = ws_id
                                await self.tasks_col.insert_one(doc_t)

            # Alert on verified UDP exposures (skipping standard HTTP/3 QUIC on 443/8443 when HTTPS TCP is already open)
            tcp_port_nums = set(merged_tcp_map.keys())
            alertable_udp = [
                u for u in verified_udp
                if u["port"] not in existing_udp_ports
                and not (u.get("service") == "quic-http3" and u["port"] in tcp_port_nums)
            ]

            for u in alertable_udp:
                u_port = u["port"]
                u_svc = u.get("service", "udp")
                u_banner = u.get("banner", "")
                if u_svc in CRITICAL_UDP_SERVICES:
                    u_risk = "critical"
                elif u_svc in HIGH_RISK_UDP_SERVICES:
                    u_risk = "high"
                else:
                    u_risk = "medium"

                await self.create_alert(
                    title=f"Exposed UDP Service: {target}:{u_port}/udp ({u_svc})",
                    description=(
                        f"Verified UDP service '{u_svc}' on {target}:{u_port}/udp responded to two independent "
                        f"protocol-crafted probes ({u_banner[:120] or 'protocol verified'})."
                    ),
                    target=target,
                    risk_level=u_risk,
                    details={
                        "target": target,
                        "ip": resolved_ip,
                        "port": u_port,
                        "protocol": "udp",
                        "service": u_svc,
                        "banner": u_banner,
                    },
                    exploitation_suggestions=[
                        f"Verify whether UDP port {u_port} ({u_svc}) needs to be reachable from the public internet.",
                        "Restrict UDP management, VPN, and reflection-capable services via perimeter firewall / security groups.",
                    ],
                    extra_key=f"{u_port}/udp/{u_svc}",
                    alert_type="udp_service_exposed",
                    root_domain=root_domain,
                )

            await self.tasks_col.update_one(
                {"_id": task_id},
                {"$set": {
                    "status": "completed",
                    "completed_at": datetime.datetime.utcnow(),
                    "duration_sec": duration_sec,
                }}
            )
            logger.info(
                f"[Deep Scan] Completed {target} in {duration_sec}s "
                f"(new_tcp={len(confirmed_new_tcp)}, udp={len(verified_udp)}, cache={used_ip_cache})"
            )

        except Exception as e:
            logger.error(f"[Deep Scan] Error scanning {target}: {e}", exc_info=True)
            await self.tasks_col.update_one(
                {"_id": task_id},
                {"$set": {"status": "failed", "error": str(e), "failed_at": datetime.datetime.utcnow()}}
            )


if __name__ == "__main__":
    agent = DeepPortScannerAgent()
    asyncio.run(agent.main_loop())
