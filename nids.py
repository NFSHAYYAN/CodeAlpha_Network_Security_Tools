"""
╔══════════════════════════════════════════════════════════════════════════════╗
║        NETWORK INTRUSION DETECTION SYSTEM — CodeAlpha Cybersecurity         ║
║                         Task 4 | Windows-Compatible                         ║
║                     Author: CodeAlpha Intern Portfolio                      ║
╚══════════════════════════════════════════════════════════════════════════════╝

Description:
    A signature-based and anomaly-based NIDS that monitors live network traffic
    for malicious or suspicious behaviour. Detects port scans, brute-force
    attempts, suspicious payloads, ping floods, DNS tunnelling, and more.
    All detections are colour-coded in the terminal and written to a structured
    JSON+CSV alert log.

Detection Modules (Rule Engine):
    ┌─────────────────────────────────────────────────────────────────────────┐
    │  RULE ID   │ CATEGORY     │ DESCRIPTION                               │
    ├────────────┼──────────────┼───────────────────────────────────────────┤
    │  NIDS-001  │ RECON        │ TCP SYN Port Scan Detection                │
    │  NIDS-002  │ RECON        │ UDP Port Scan Detection                    │
    │  NIDS-003  │ BRUTE-FORCE  │ SSH Brute-Force (Port 22 flood)            │
    │  NIDS-004  │ BRUTE-FORCE  │ HTTP/HTTPS Login Brute-Force               │
    │  NIDS-005  │ EXPLOIT      │ Suspicious Payload Signature Match         │
    │  NIDS-006  │ DOS          │ ICMP Flood (Ping Flood / Smurf)            │
    │  NIDS-007  │ EXFILTRATION │ Large DNS Query (Possible DNS Tunnelling)  │
    │  NIDS-008  │ POLICY       │ Cleartext Credentials in HTTP POST         │
    │  NIDS-009  │ RECON        │ NULL / FIN / Xmas TCP Scan                 │
    │  NIDS-010  │ DOS          │ SYN Flood Attack                           │
    └─────────────────────────────────────────────────────────────────────────┘

Requirements:
    - Windows 10/11 (64-bit)
    - Python 3.8+
    - Npcap with WinPcap compatibility mode
    - Run as Administrator
    - pip install scapy colorama

Usage:
    python nids.py [--iface <name>] [--log <dir>] [--sensitivity high|medium|low]
                   [--list-ifaces] [--quiet]
"""

import sys
import os
import json
import csv
import signal
import datetime
import argparse
import traceback
import re
from collections import defaultdict, deque
from threading import Lock

# ── Dependency guard ───────────────────────────────────────────────────────────
try:
    from colorama import Fore, Back, Style, init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    print("[ERROR] colorama not installed. Run: pip install colorama")
    sys.exit(1)

from scapy.all import sniff, get_if_list, Ether, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, Raw, ARP
from scapy.layers.http import HTTPRequest

# ── Colour definitions ─────────────────────────────────────────────────────────
C_BAN   = Fore.RED    + Style.BRIGHT
C_HDR   = Fore.WHITE  + Style.BRIGHT
C_CRIT  = Fore.RED    + Style.BRIGHT
C_HIGH  = Fore.RED
C_MED   = Fore.YELLOW + Style.BRIGHT
C_LOW   = Fore.YELLOW
C_INFO  = Fore.CYAN
C_OK    = Fore.GREEN
C_DIM   = Style.DIM
C_RST   = Style.RESET_ALL

# ── Severity levels ────────────────────────────────────────────────────────────
SEV_CRITICAL = "CRITICAL"
SEV_HIGH     = "HIGH"
SEV_MEDIUM   = "MEDIUM"
SEV_LOW      = "LOW"
SEV_INFO     = "INFO"

SEV_COLOUR = {
    SEV_CRITICAL: C_CRIT,
    SEV_HIGH:     C_HIGH,
    SEV_MEDIUM:   C_MED,
    SEV_LOW:      C_LOW,
    SEV_INFO:     C_INFO,
}


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1: CONFIGURATION — DETECTION THRESHOLDS & SIGNATURES
# ══════════════════════════════════════════════════════════════════════════════

# Time window in seconds used for rate-based detections
RATE_WINDOW_SECONDS = 10

# Sensitivity tiers — these scale detection thresholds
SENSITIVITY_PROFILES = {
    "high":   {"syn_scan": 5,   "udp_scan": 5,  "ssh_bf": 4,   "http_bf": 6,  "icmp_flood": 10,  "syn_flood": 15},
    "medium": {"syn_scan": 15,  "udp_scan": 15, "ssh_bf": 8,   "http_bf": 15, "icmp_flood": 30,  "syn_flood": 40},
    "low":    {"syn_scan": 30,  "udp_scan": 30, "ssh_bf": 15,  "http_bf": 30, "icmp_flood": 100, "syn_flood": 100},
}

# Malicious payload signatures — regex patterns matched against raw packet bytes
# Each entry: (rule_id, description, severity, regex_pattern)
PAYLOAD_SIGNATURES = [
    ("NIDS-005a", "SQL Injection Attempt",       SEV_HIGH,     rb"(?i)(union\s+select|select\s+\*\s+from|drop\s+table|insert\s+into|1\s*=\s*1|or\s+1\s*=\s*1)"),
    ("NIDS-005b", "Cross-Site Scripting (XSS)",  SEV_HIGH,     rb"(?i)(<script[\s>]|javascript:|onerror\s*=|onload\s*=|alert\s*\()"),
    ("NIDS-005c", "Directory Traversal",         SEV_HIGH,     rb"(\.\.\/|\.\.\\|\.\./|%2e%2e%2f|%252e%252e%252f)"),
    ("NIDS-005d", "Shell Command Injection",      SEV_CRITICAL, rb"(?i)(;?\s*(ls|cat|whoami|id|uname|wget|curl|bash|sh|cmd|powershell)\s)"),
    ("NIDS-005e", "Metasploit/Meterpreter Sig",  SEV_CRITICAL, rb"(meterpreter|metasploit|MSFVENOM|shellcode)"),
    ("NIDS-005f", "EICAR Test Signature",         SEV_HIGH,     rb"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}"),
    ("NIDS-005g", "Nmap OS Detection Probe",      SEV_MEDIUM,   rb"(\x00\x00\x00\x00\x00\x00|\xff\xff\xff\xff\xff\xff)"),
    ("NIDS-008a", "Cleartext Password in POST",   SEV_HIGH,     rb"(?i)(password|passwd|pwd)\s*=\s*\w+"),
    ("NIDS-008b", "Cleartext API Key / Token",    SEV_MEDIUM,   rb"(?i)(api_key|apikey|access_token|auth_token)\s*[=:]\s*[\w\-\.]+"),
]

# Well-known malicious/scanning destination ports to flag if accessed in bulk
SENSITIVE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 2: STATE TRACKING — RATE COUNTERS & CONNECTION TABLES
# ══════════════════════════════════════════════════════════════════════════════

class RateTracker:
    """
    Tracks event counts per source IP within a sliding time window.
    Uses a deque of timestamps to efficiently expire old events.

    Example: SYN packets from 192.168.1.5 in the last 10 seconds.
    """

    def __init__(self, window_seconds=RATE_WINDOW_SECONDS):
        self.window = window_seconds
        # {src_ip: {key: deque([timestamp, ...])}}
        self._data: dict[str, dict[str, deque]] = defaultdict(lambda: defaultdict(deque))
        self._lock = Lock()

    def record(self, src_ip: str, key: str) -> int:
        """
        Record one event for (src_ip, key) at the current time.
        Returns the total count within the window after recording.
        """
        now = datetime.datetime.now().timestamp()
        cutoff = now - self.window

        with self._lock:
            dq = self._data[src_ip][key]
            dq.append(now)
            # Expire events outside the sliding window
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)

    def count(self, src_ip: str, key: str) -> int:
        """Return current event count within the window (no new record)."""
        now = datetime.datetime.now().timestamp()
        cutoff = now - self.window
        with self._lock:
            dq = self._data[src_ip][key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)

    def unique_keys(self, src_ip: str) -> set:
        """Return the set of unique keys seen from a source IP (e.g. unique ports)."""
        with self._lock:
            now = datetime.datetime.now().timestamp()
            cutoff = now - self.window
            result = set()
            for key, dq in self._data[src_ip].items():
                while dq and dq[0] < cutoff:
                    dq.popleft()
                if dq:
                    result.add(key)
            return result


# ── Global state objects ───────────────────────────────────────────────────────
rate_tracker   = RateTracker()      # Tracks per-IP event rates
alert_count    = 0                  # Total alerts fired this session
packet_count   = 0                  # Total packets inspected
alert_stats    = defaultdict(int)   # {rule_id: alert_count}

# Stores IPs that have already triggered a specific alert to prevent spam
# Format: {(src_ip, rule_id): last_alert_timestamp}
alert_cooldown: dict = {}
ALERT_COOLDOWN_SECONDS = 30         # Minimum seconds between identical alerts

log_dir        = "."
csv_log_handle = None
csv_log_writer = None
quiet_mode     = False
thresholds     = SENSITIVITY_PROFILES["medium"]  # Default sensitivity


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 3: ALERTING ENGINE
# ══════════════════════════════════════════════════════════════════════════════

def fire_alert(rule_id: str, severity: str, src_ip: str, dst_ip: str,
               src_port, dst_port, description: str, extra: str = ""):
    """
    Central alert function — formats and emits a detection event to both
    the terminal and the CSV/JSON log files.
    Enforces a per-(src_ip, rule_id) cooldown to suppress repeated alerts.
    """
    global alert_count

    # ── Cooldown check — don't spam the same alert from the same IP ───────────
    cooldown_key = (src_ip, rule_id)
    now = datetime.datetime.now().timestamp()
    last_fired = alert_cooldown.get(cooldown_key, 0)
    if now - last_fired < ALERT_COOLDOWN_SECONDS:
        return   # Still in cooldown; suppress this alert

    alert_cooldown[cooldown_key] = now
    alert_count += 1
    alert_stats[rule_id] += 1

    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    colour    = SEV_COLOUR.get(severity, C_INFO)

    # ── Terminal output ────────────────────────────────────────────────────────
    if not quiet_mode:
        box_top    = f"╔{'═'*76}╗"
        box_mid    = f"║ {'ALERT #' + str(alert_count):<74} ║"
        box_bottom = f"╚{'═'*76}╝"

        print(colour + box_top)
        print(colour + box_mid)
        print(colour + f"║  [{severity:<8}]  Rule: {rule_id:<10}  {description:<46} ║")
        print(colour + f"║  Time   : {timestamp:<67}║")
        print(colour + f"║  Source : {src_ip!s:<20} Port: {str(src_port or 'N/A'):<10}               ║")
        print(colour + f"║  Dest   : {dst_ip!s:<20} Port: {str(dst_port or 'N/A'):<10}               ║")
        if extra:
            print(colour + f"║  Detail : {extra[:67]:<67}║")
        print(colour + box_bottom + C_RST)

    # ── Structured JSON log ────────────────────────────────────────────────────
    alert_record = {
        "alert_no":    alert_count,
        "timestamp":   timestamp,
        "rule_id":     rule_id,
        "severity":    severity,
        "description": description,
        "src_ip":      str(src_ip),
        "src_port":    str(src_port or ""),
        "dst_ip":      str(dst_ip),
        "dst_port":    str(dst_port or ""),
        "detail":      extra,
    }

    json_path = os.path.join(log_dir, "nids_alerts.json")
    try:
        with open(json_path, "a", encoding="utf-8") as jf:
            jf.write(json.dumps(alert_record) + "\n")
    except IOError:
        pass

    # ── CSV log ────────────────────────────────────────────────────────────────
    if csv_log_writer:
        try:
            csv_log_writer.writerow(alert_record)
            csv_log_handle.flush()
        except Exception:
            pass


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4: DETECTION RULES
# ══════════════════════════════════════════════════════════════════════════════

def rule_syn_port_scan(pkt, src_ip, dst_ip, threshold):
    """
    NIDS-001: TCP SYN Port Scan
    Detects a single IP sending SYN packets to many different destination ports
    within the rate window (classic nmap -sS behaviour).
    """
    if not (pkt.haslayer(TCP) and pkt[TCP].flags == 0x002):  # Pure SYN only
        return

    port = pkt[TCP].dport
    rate_tracker.record(src_ip, f"syn_port_{port}")
    unique_ports = rate_tracker.unique_keys(src_ip)

    # Filter: only count ports with at least one SYN recorded
    syn_ports = {k for k in unique_ports if k.startswith("syn_port_")}

    if len(syn_ports) >= threshold:
        fire_alert(
            "NIDS-001", SEV_HIGH, src_ip, dst_ip,
            pkt[TCP].sport, pkt[TCP].dport,
            "TCP SYN Port Scan Detected",
            f"Scanned {len(syn_ports)} unique ports in {RATE_WINDOW_SECONDS}s window"
        )


def rule_udp_port_scan(pkt, src_ip, dst_ip, threshold):
    """
    NIDS-002: UDP Port Scan
    Same logic as SYN scan but for UDP datagrams targeting many ports.
    """
    if not pkt.haslayer(UDP):
        return

    port = pkt[UDP].dport
    rate_tracker.record(src_ip, f"udp_port_{port}")
    unique_ports = {k for k in rate_tracker.unique_keys(src_ip) if k.startswith("udp_port_")}

    if len(unique_ports) >= threshold:
        fire_alert(
            "NIDS-002", SEV_MEDIUM, src_ip, dst_ip,
            pkt[UDP].sport, pkt[UDP].dport,
            "UDP Port Scan Detected",
            f"Scanned {len(unique_ports)} unique UDP ports in {RATE_WINDOW_SECONDS}s"
        )


def rule_ssh_brute_force(pkt, src_ip, dst_ip, threshold):
    """
    NIDS-003: SSH Brute-Force
    A high number of TCP connections to port 22 from one IP in a short window
    is a strong indicator of automated SSH password guessing.
    """
    if not (pkt.haslayer(TCP) and pkt[TCP].dport == 22 and pkt[TCP].flags == 0x002):
        return

    count = rate_tracker.record(src_ip, "ssh_syn")
    if count >= threshold:
        fire_alert(
            "NIDS-003", SEV_HIGH, src_ip, dst_ip,
            pkt[TCP].sport, 22,
            "SSH Brute-Force Attack Detected",
            f"{count} SYN packets to port 22 in {RATE_WINDOW_SECONDS}s"
        )


def rule_http_brute_force(pkt, src_ip, dst_ip, threshold):
    """
    NIDS-004: HTTP/HTTPS Brute-Force
    Many TCP SYNs to ports 80 or 443 from the same IP — typical of
    automated login form brute-forcing or web scraping bots.
    """
    if not pkt.haslayer(TCP):
        return
    if pkt[TCP].dport not in (80, 443, 8080, 8443):
        return
    if pkt[TCP].flags != 0x002:   # Only SYN packets
        return

    count = rate_tracker.record(src_ip, "http_syn")
    if count >= threshold:
        fire_alert(
            "NIDS-004", SEV_MEDIUM, src_ip, dst_ip,
            pkt[TCP].sport, pkt[TCP].dport,
            "HTTP/HTTPS Brute-Force Detected",
            f"{count} HTTP SYN packets in {RATE_WINDOW_SECONDS}s"
        )


def rule_payload_signatures(pkt, src_ip, dst_ip):
    """
    NIDS-005 / NIDS-008: Malicious Payload Signature Matching
    Extracts raw bytes from the packet payload and tests them against the
    PAYLOAD_SIGNATURES list using compiled regex patterns.
    """
    if not pkt.haslayer(Raw):
        return

    try:
        payload = bytes(pkt[Raw].load)
    except Exception:
        return

    for rule_id, description, severity, pattern in PAYLOAD_SIGNATURES:
        try:
            if re.search(pattern, payload, re.DOTALL):
                # Extract a short printable preview of the matched payload
                preview = "".join(
                    chr(b) if 32 <= b < 127 else "." for b in payload[:80]
                )
                sport = pkt[TCP].sport if pkt.haslayer(TCP) else (
                        pkt[UDP].sport if pkt.haslayer(UDP) else None)
                dport = pkt[TCP].dport if pkt.haslayer(TCP) else (
                        pkt[UDP].dport if pkt.haslayer(UDP) else None)
                fire_alert(
                    rule_id, severity, src_ip, dst_ip, sport, dport,
                    description,
                    f"Payload: {preview[:60]}"
                )
        except re.error:
            pass  # Malformed pattern; skip silently


def rule_icmp_flood(pkt, src_ip, dst_ip, threshold):
    """
    NIDS-006: ICMP Flood / Ping Flood
    A single host sending many ICMP Echo Requests is a classic DoS vector.
    """
    if not (pkt.haslayer(ICMP) and pkt[ICMP].type == 8):  # type 8 = Echo Request
        return

    count = rate_tracker.record(src_ip, "icmp_echo")
    if count >= threshold:
        fire_alert(
            "NIDS-006", SEV_HIGH, src_ip, dst_ip,
            None, None,
            "ICMP Flood Attack Detected",
            f"{count} ICMP Echo Requests from {src_ip} in {RATE_WINDOW_SECONDS}s"
        )


def rule_dns_tunnelling(pkt, src_ip, dst_ip):
    """
    NIDS-007: DNS Tunnelling Detection
    DNS tunnelling tools encode data in unusually long subdomain labels.
    A queried hostname exceeding 50 chars is highly suspicious.
    """
    if not (pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR)):
        return

    try:
        qname = pkt[DNSQR].qname
        if isinstance(qname, bytes):
            qname = qname.decode(errors="ignore").rstrip(".")

        # Longest subdomain label (split by dots)
        labels = qname.split(".")
        max_label_len = max(len(l) for l in labels) if labels else 0

        # Alert if any single label is suspiciously long (> 50 chars)
        # or total query name is very long (> 100 chars)
        if max_label_len > 50 or len(qname) > 100:
            fire_alert(
                "NIDS-007", SEV_HIGH, src_ip, dst_ip,
                pkt[UDP].sport if pkt.haslayer(UDP) else None, 53,
                "Possible DNS Tunnelling Detected",
                f"DNS query: {qname[:70]} (len={len(qname)}, max_label={max_label_len})"
            )
    except Exception:
        pass


def rule_stealth_scans(pkt, src_ip, dst_ip):
    """
    NIDS-009: NULL / FIN / Xmas Stealth Scans
    These send packets with unusual flag combinations to map open ports
    while evading simple firewalls. Standard stacks ignore them but
    open ports may not send RST.
      - NULL scan:  Flags = 0x000
      - FIN scan:   Flags = 0x001
      - Xmas scan:  Flags = 0x029 (FIN+PSH+URG)
    """
    if not pkt.haslayer(TCP):
        return

    flags = int(pkt[TCP].flags)
    scan_type = None

    if flags == 0x000:
        scan_type = "NULL"
    elif flags == 0x001:
        scan_type = "FIN"
    elif flags == 0x029:
        scan_type = "XMAS (FIN+PSH+URG)"

    if scan_type:
        fire_alert(
            "NIDS-009", SEV_HIGH, src_ip, dst_ip,
            pkt[TCP].sport, pkt[TCP].dport,
            f"Stealth TCP {scan_type} Scan Detected",
            f"Unusual TCP flags=0x{flags:03x} from {src_ip}:{pkt[TCP].sport}"
        )


def rule_syn_flood(pkt, src_ip, dst_ip, threshold):
    """
    NIDS-010: SYN Flood (DoS)
    A massive volume of SYN packets from one IP aimed at a single port —
    intended to exhaust the server's TCP connection table.
    Different from port scan: here we track SYNs to the SAME destination port.
    """
    if not (pkt.haslayer(TCP) and pkt[TCP].flags == 0x002):
        return

    dport = pkt[TCP].dport
    count = rate_tracker.record(src_ip, f"synflood_{dport}")

    if count >= threshold:
        fire_alert(
            "NIDS-010", SEV_CRITICAL, src_ip, dst_ip,
            pkt[TCP].sport, dport,
            "SYN Flood DoS Attack Detected",
            f"{count} SYNs to port {dport} from {src_ip} in {RATE_WINDOW_SECONDS}s"
        )


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5: PACKET PIPELINE
# ══════════════════════════════════════════════════════════════════════════════

def inspect_packet(pkt):
    """
    Main packet handler — called by Scapy for every captured frame.
    Routes the packet through each detection rule sequentially.
    Only processes packets with an IP layer (ignores non-IP frames).
    """
    global packet_count
    packet_count += 1

    # ── Print a lightweight traffic ticker every 50 packets ───────────────────
    if not quiet_mode and packet_count % 50 == 0:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        print(
            C_DIM + f"  [{ts}] Packets inspected: {packet_count:,} | "
            f"Alerts fired: {alert_count}" + C_RST
        )

    # ── Only process IPv4 packets ──────────────────────────────────────────────
    if not pkt.haslayer(IP):
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst

    # ── Run each detection rule ────────────────────────────────────────────────
    # Rule order matters: fast/cheap checks first; expensive regex last

    try:
        rule_stealth_scans(pkt, src_ip, dst_ip)
    except Exception:
        pass

    try:
        rule_syn_port_scan(pkt, src_ip, dst_ip, thresholds["syn_scan"])
    except Exception:
        pass

    try:
        rule_udp_port_scan(pkt, src_ip, dst_ip, thresholds["udp_scan"])
    except Exception:
        pass

    try:
        rule_syn_flood(pkt, src_ip, dst_ip, thresholds["syn_flood"])
    except Exception:
        pass

    try:
        rule_ssh_brute_force(pkt, src_ip, dst_ip, thresholds["ssh_bf"])
    except Exception:
        pass

    try:
        rule_http_brute_force(pkt, src_ip, dst_ip, thresholds["http_bf"])
    except Exception:
        pass

    try:
        rule_icmp_flood(pkt, src_ip, dst_ip, thresholds["icmp_flood"])
    except Exception:
        pass

    try:
        rule_dns_tunnelling(pkt, src_ip, dst_ip)
    except Exception:
        pass

    try:
        rule_payload_signatures(pkt, src_ip, dst_ip)
    except Exception:
        pass


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6: BANNER, UI HELPERS, SUMMARY
# ══════════════════════════════════════════════════════════════════════════════

def print_banner(args_sensitivity, args_iface):
    print(C_BAN + "╔" + "═" * 76 + "╗")
    print(C_BAN + "║" + " " * 76 + "║")
    print(C_BAN + "║   ███╗   ██╗██╗██████╗ ███████╗                                          ║")
    print(C_BAN + "║   ████╗  ██║██║██╔══██╗██╔════╝                                          ║")
    print(C_BAN + "║   ██╔██╗ ██║██║██║  ██║███████╗                                          ║")
    print(C_BAN + "║   ██║╚██╗██║██║██║  ██║╚════██║                                          ║")
    print(C_BAN + "║   ██║ ╚████║██║██████╔╝███████║  Network Intrusion Detection System      ║")
    print(C_BAN + "║   ╚═╝  ╚═══╝╚═╝╚═════╝ ╚══════╝  CodeAlpha Internship — Task 4          ║")
    print(C_BAN + "║" + " " * 76 + "║")
    print(C_BAN + "╠" + "═" * 76 + "╣")
    print(C_BAN + f"║  Sensitivity : {args_sensitivity.upper():<60} ║")
    print(C_BAN + f"║  Interface   : {str(args_iface or 'Auto-select'):<60} ║")
    print(C_BAN + f"║  Started At  : {datetime.datetime.now():%Y-%m-%d %H:%M:%S}                                   ║")
    print(C_BAN + "║  Press Ctrl+C to stop capture and view summary                          ║")
    print(C_BAN + "╚" + "═" * 76 + "╝" + C_RST)
    print()

    # Print active rule table
    print(C_HDR + f"  {'RULE ID':<12} {'CATEGORY':<14} DESCRIPTION")
    print(C_DIM + "  " + "─" * 70)
    rules = [
        ("NIDS-001", "RECON",        "TCP SYN Port Scan"),
        ("NIDS-002", "RECON",        "UDP Port Scan"),
        ("NIDS-003", "BRUTE-FORCE",  "SSH Brute-Force"),
        ("NIDS-004", "BRUTE-FORCE",  "HTTP/HTTPS Brute-Force"),
        ("NIDS-005", "EXPLOIT",      "Malicious Payload Signature Match"),
        ("NIDS-006", "DOS",          "ICMP Flood Attack"),
        ("NIDS-007", "EXFILTRATION", "DNS Tunnelling Detection"),
        ("NIDS-008", "POLICY",       "Cleartext Credentials in HTTP"),
        ("NIDS-009", "RECON",        "Stealth TCP Scan (NULL/FIN/Xmas)"),
        ("NIDS-010", "DOS",          "SYN Flood Attack"),
    ]
    for rid, cat, desc in rules:
        print(C_OK + f"  {rid:<12} {cat:<14} {desc}")
    print()
    print(C_INFO + "  [*] Monitoring started. Waiting for suspicious traffic...\n")


def list_interfaces():
    print(C_HDR + "\n[*] Available Network Interfaces:\n")
    try:
        for idx, iface in enumerate(get_windows_if_list()):
            name  = iface.get("name", "N/A")
            ips   = ", ".join(iface.get("ips", [])) or "No IP"
            desc  = iface.get("description", "")[:40]
            print(C_INFO + f"  [{idx}] {name:<40} {ips:<18} {desc}")
    except Exception:
        for idx, iface in enumerate(get_if_list()):
            print(C_INFO + f"  [{idx}] {iface}")
    print()


def print_summary():
    print(C_HDR + "\n\n" + "═" * 60)
    print(C_HDR + "  NIDS SESSION SUMMARY")
    print(C_HDR + "═" * 60)
    print(C_INFO + f"  Total packets inspected : {packet_count:,}")
    print(C_INFO + f"  Total alerts fired      : {alert_count}")
    print(C_INFO + f"  Log directory           : {os.path.abspath(log_dir)}")

    if alert_stats:
        print(C_HDR + "\n  ALERTS BY RULE:")
        print(C_DIM + "  " + "─" * 40)
        for rule_id, count in sorted(alert_stats.items()):
            bar = "█" * min(count, 20)
            print(C_HIGH + f"  {rule_id:<12} {count:>4}  {bar}")
    else:
        print(C_OK + "\n  [+] No intrusions detected during this session.")

    print(C_HDR + "═" * 60 + C_RST)


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 7: GRACEFUL SHUTDOWN, ARGUMENT PARSING, ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def graceful_shutdown(signum=None, frame=None):
    print(C_BAN + "\n  [!] Stopping NIDS... (Ctrl+C received)")
    if csv_log_handle:
        try:
            csv_log_handle.flush()
            csv_log_handle.close()
        except Exception:
            pass
    print_summary()
    sys.exit(0)


def parse_args():
    parser = argparse.ArgumentParser(
        description="CodeAlpha NIDS — Network Intrusion Detection System (Windows)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("--iface", "-i", default=None,
        help="Network interface name/GUID. Default: Scapy auto-select.")
    parser.add_argument("--log", "-l", default="nids_logs",
        help="Directory to store alert logs. Default: ./nids_logs/")
    parser.add_argument("--sensitivity", "-s",
        choices=["high", "medium", "low"], default="medium",
        help="Detection sensitivity (default: medium). High = more alerts, more false positives.")
    parser.add_argument("--list-ifaces", "-L", action="store_true",
        help="List available network interfaces and exit.")
    parser.add_argument("--quiet", "-q", action="store_true",
        help="Suppress packet ticker; only print alert boxes.")
    return parser.parse_args()


def check_admin():
    try:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print(C_BAN + "\n  [!] WARNING: Not running as Administrator!")
            print(C_BAN +   "      NIDS requires elevated privileges for raw packet capture.")
            print(C_BAN +   "      Right-click PowerShell → 'Run as administrator'.\n")
    except Exception:
        pass


def setup_logging(directory):
    """Create the log directory and open the CSV alert log."""
    global csv_log_handle, csv_log_writer, log_dir
    log_dir = directory
    os.makedirs(directory, exist_ok=True)

    fieldnames = ["alert_no", "timestamp", "rule_id", "severity", "description",
                  "src_ip", "src_port", "dst_ip", "dst_port", "detail"]
    csv_path = os.path.join(directory, "nids_alerts.csv")
    try:
        f = open(csv_path, "w", newline="", encoding="utf-8")
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        csv_log_handle = f
        csv_log_writer = w
        print(C_OK + f"  [+] Alert logs → {os.path.abspath(directory)}/")
    except IOError as e:
        print(C_BAN + f"  [!] Cannot create log file: {e}")


def main():
    global thresholds, quiet_mode

    args = parse_args()

    signal.signal(signal.SIGINT, graceful_shutdown)

    if args.list_ifaces:
        list_interfaces()
        return

    thresholds  = SENSITIVITY_PROFILES[args.sensitivity]
    quiet_mode  = args.quiet

    print_banner(args.sensitivity, args.iface)
    check_admin()
    setup_logging(args.log)

    print(C_INFO + f"\n  [*] Thresholds ({args.sensitivity.upper()} sensitivity):")
    for k, v in thresholds.items():
        print(C_DIM + f"      {k:<20} → {v} events / {RATE_WINDOW_SECONDS}s")
    print()

    try:
        sniff(
            iface=args.iface or None,
            prn=inspect_packet,
            store=False,
        )
    except PermissionError:
        print(C_BAN + "\n  [!] PermissionError: Run as Administrator.")
        sys.exit(1)
    except OSError as e:
        if "No such device" in str(e) or "invalid" in str(e).lower():
            print(C_BAN + f"\n  [!] Interface error: {e}")
            print(C_BAN +   "      Use --list-ifaces to see valid names.")
        else:
            print(C_BAN + f"\n  [!] OS error: {e}")
        sys.exit(1)
    except Exception as e:
        print(C_BAN + f"\n  [!] Unexpected error: {e}")
        traceback.print_exc()
        sys.exit(1)

    graceful_shutdown()


if __name__ == "__main__":
    main()
