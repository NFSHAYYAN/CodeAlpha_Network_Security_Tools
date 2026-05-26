"""
╔══════════════════════════════════════════════════════════════════════════════╗
║              NETWORK SNIFFER — CodeAlpha Cybersecurity Internship           ║
║                         Task 1 | Windows-Compatible                         ║
║                     Author: CodeAlpha Intern Portfolio                      ║
╚══════════════════════════════════════════════════════════════════════════════╝

Descripy network_sniffer.pyption:
    A production-grade, real-time network packet sniffer built with Scapy.
    Captures live traffic on a selected interface, decodes packet layers
    (Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP), and logs everything to a CSV
    file for offline analysis.

Requirements:
    - Windows 10/11 (64-bit)
    - Python 3.8+
    - Npcap installed with WinPcap compatibility mode
    - Run as Administrator (required for raw packet capture)
    - pip install scapy colorama pandas tabulate

Usage:
    python network_sniffer.py [--iface <name>] [--count <n>] [--filter <bpf>]
                               [--log <file.csv>] [--list-ifaces]
"""

import sys
import os
import argparse
import csv
import signal
import datetime
import traceback
from collections import defaultdict

# ── Dependency guard ───────────────────────────────────────────────────────────
try:
    from colorama import Fore, Back, Style, init as colorama_init
    colorama_init(autoreset=True)        # Auto-reset colours after each print
except ImportError:
    print("[ERROR] colorama not installed. Run: pip install colorama")
    sys.exit(1)

from scapy.all import sniff, get_if_list, conf, Ether, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, Raw, ARP
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
# ── Terminal colour palette ────────────────────────────────────────────────────
C_BANNER   = Fore.CYAN   + Style.BRIGHT
C_HEADER   = Fore.WHITE  + Style.BRIGHT
C_TCP      = Fore.GREEN
C_UDP      = Fore.YELLOW
C_ICMP     = Fore.MAGENTA
C_DNS      = Fore.CYAN
C_HTTP     = Fore.BLUE   + Style.BRIGHT
C_ARP      = Fore.WHITE
C_ERR      = Fore.RED    + Style.BRIGHT
C_INFO     = Fore.WHITE
C_DIM      = Style.DIM
C_RESET    = Style.RESET_ALL

# ── Global state ───────────────────────────────────────────────────────────────
packet_count   = 0          # Total packets captured this session
protocol_stats = defaultdict(int)   # {protocol_name: packet_count}
csv_writer     = None       # CSV writer handle (set up in main)
csv_file_handle = None      # Raw file handle for flushing/closing
log_path       = None       # Path to the log file


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1: BANNER & INTERFACE HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def print_banner():
    """Print a styled ASCII banner at startup."""
    print(C_BANNER + "═" * 78)
    print(C_BANNER + "  ███╗   ██╗███████╗████████╗    ███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗  ")
    print(C_BANNER + "  ████╗  ██║██╔════╝╚══██╔══╝    ██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗ ")
    print(C_BANNER + "  ██╔██╗ ██║█████╗     ██║       ███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝ ")
    print(C_BANNER + "  ██║╚██╗██║██╔══╝     ██║       ╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗ ")
    print(C_BANNER + "  ██║ ╚████║███████╗   ██║       ███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║ ")
    print(C_BANNER + "  ╚═╝  ╚═══╝╚══════╝   ╚═╝       ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝ ")
    print(C_BANNER + "═" * 78)
    print(C_BANNER + f"   CodeAlpha Internship  |  Task 1: Network Sniffer  |  {datetime.datetime.now():%Y-%m-%d %H:%M:%S}")
    print(C_BANNER + "═" * 78 + C_RESET)


def list_interfaces():
    """
    List all available network interfaces on Windows.
    Uses Scapy's get_windows_if_list() for human-readable names,
    then cross-references with get_if_list() for internal GUIDs.
    """
    print(C_HEADER + "\n[*] Available Network Interfaces:\n")
    print(C_DIM + f"  {'IDX':<5} {'NAME':<40} {'IP ADDRESS':<18} {'DESCRIPTION'}")
    print(C_DIM + "  " + "─" * 85)

    try:
        # Windows-friendly interface list with descriptions
        win_ifaces = get_windows_if_list()
        for idx, iface in enumerate(win_ifaces):
            name = iface.get("name", "N/A")
            desc = iface.get("description", "")[:40]
            ips  = ", ".join(iface.get("ips", [])) or "No IP"
            print(C_INFO + f"  {idx:<5} {name:<40} {ips:<18} {desc}")
    except Exception:
        # Fallback: plain GUID list from Scapy
        for idx, iface in enumerate(get_if_list()):
            print(C_INFO + f"  [{idx}] {iface}")

    print()


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 2: PACKET PARSING LOGIC
# ══════════════════════════════════════════════════════════════════════════════

def get_tcp_flags(pkt):
    """Decode TCP flags into a human-readable string like SYN, ACK."""
    flags = []
    tcp = pkt[TCP]
    flag_map = {
        0x001: "FIN",
        0x002: "SYN",
        0x004: "RST",
        0x008: "PSH",
        0x010: "ACK",
        0x020: "URG",
    }
    for bit, name in flag_map.items():
        if tcp.flags & bit:
            flags.append(name)
    return "+".join(flags) if flags else "NONE"


def extract_http_info(pkt):
    """
    Try to pull HTTP method, host, and path from an HTTP layer.
    Returns a dict with 'method', 'host', 'path' or empty strings.
    """
    info = {"method": "", "host": "", "path": ""}
    try:
        if pkt.haslayer(HTTPRequest):
            req = pkt[HTTPRequest]
            info["method"] = req.Method.decode(errors="ignore") if req.Method else ""
            info["host"]   = req.Host.decode(errors="ignore")   if req.Host   else ""
            info["path"]   = req.Path.decode(errors="ignore")   if req.Path   else ""
    except Exception:
        pass
    return info


def extract_dns_info(pkt):
    """
    Extract queried domain from a DNS question record.
    Returns the queried name as a string, or empty string.
    """
    try:
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0:   # qr=0 means query
            qname = pkt[DNSQR].qname
            if isinstance(qname, bytes):
                return qname.decode(errors="ignore").rstrip(".")
    except Exception:
        pass
    return ""


def extract_payload_preview(pkt, max_bytes=64):
    """
    Safely extract a UTF-8 printable preview of the raw payload.
    Non-printable bytes are replaced with dots.
    """
    try:
        if pkt.haslayer(Raw):
            raw = bytes(pkt[Raw].load[:max_bytes])
            # Replace non-printable characters with '.'
            return "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
    except Exception:
        pass
    return ""


def parse_packet(pkt):
    """
    Core parsing function — called for every captured packet.
    Determines packet type, extracts all relevant fields, returns
    a structured dict with all the information we care about.
    """
    global packet_count, protocol_stats

    packet_count += 1
    timestamp = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

    # ── Initialise record with safe defaults ──────────────────────────────────
    record = {
        "no":        packet_count,
        "time":      timestamp,
        "proto":     "OTHER",
        "src_ip":    "",
        "dst_ip":    "",
        "src_port":  "",
        "dst_port":  "",
        "length":    len(pkt),
        "info":      "",
        "payload":   "",
    }

    # ── ARP layer ─────────────────────────────────────────────────────────────
    if pkt.haslayer(ARP):
        record["proto"]  = "ARP"
        record["src_ip"] = pkt[ARP].psrc
        record["dst_ip"] = pkt[ARP].pdst
        op = "REQUEST" if pkt[ARP].op == 1 else "REPLY"
        record["info"]   = f"ARP {op} — Who has {pkt[ARP].pdst}? Tell {pkt[ARP].psrc}"

    # ── IPv4 / IPv6 layer (base) ───────────────────────────────────────────────
    elif pkt.haslayer(IP):
        record["src_ip"] = pkt[IP].src
        record["dst_ip"] = pkt[IP].dst

        # ── ICMP ──────────────────────────────────────────────────────────────
        if pkt.haslayer(ICMP):
            record["proto"] = "ICMP"
            type_map = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
            icmp_type = type_map.get(pkt[ICMP].type, f"Type {pkt[ICMP].type}")
            record["info"] = f"ICMP {icmp_type}"

        # ── TCP ───────────────────────────────────────────────────────────────
        elif pkt.haslayer(TCP):
            record["src_port"] = pkt[TCP].sport
            record["dst_port"] = pkt[TCP].dport
            flags = get_tcp_flags(pkt)

            # Check for HTTP inside TCP
            if pkt.haslayer(HTTPRequest) or pkt.haslayer(HTTPResponse):
                record["proto"] = "HTTP"
                http_info = extract_http_info(pkt)
                if http_info["method"]:
                    record["info"] = (
                        f"HTTP {http_info['method']} "
                        f"http://{http_info['host']}{http_info['path']}"
                    )
                else:
                    record["info"] = "HTTP Response"
            else:
                record["proto"] = "TCP"
                record["info"]  = f"TCP [{flags}] Seq={pkt[TCP].seq} Ack={pkt[TCP].ack}"

            record["payload"] = extract_payload_preview(pkt)

        # ── UDP ───────────────────────────────────────────────────────────────
        elif pkt.haslayer(UDP):
            record["src_port"] = pkt[UDP].sport
            record["dst_port"] = pkt[UDP].dport

            # Check for DNS inside UDP (port 53)
            if pkt.haslayer(DNS):
                record["proto"] = "DNS"
                domain = extract_dns_info(pkt)
                record["info"] = f"DNS Query → {domain}" if domain else "DNS Response"
            else:
                record["proto"] = "UDP"
                record["info"]  = f"UDP Datagram len={pkt[UDP].len}"

            record["payload"] = extract_payload_preview(pkt)

    elif pkt.haslayer(IPv6):
        # Basic IPv6 support
        record["src_ip"] = pkt[IPv6].src
        record["dst_ip"] = pkt[IPv6].dst
        record["proto"]  = "IPv6"

    # ── Track protocol statistics ──────────────────────────────────────────────
    protocol_stats[record["proto"]] += 1

    return record


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 3: TERMINAL OUTPUT FORMATTING
# ══════════════════════════════════════════════════════════════════════════════

def colour_for_proto(proto):
    """Return the terminal colour code for a given protocol name."""
    return {
        "TCP":   C_TCP,
        "UDP":   C_UDP,
        "ICMP":  C_ICMP,
        "DNS":   C_DNS,
        "HTTP":  C_HTTP,
        "ARP":   C_ARP,
        "IPv6":  Fore.CYAN,
    }.get(proto, C_INFO)


def print_packet_line(record):
    """
    Print one formatted line per packet to the terminal.
    Layout: #NO  TIME       PROTO  SRC_IP:PORT → DST_IP:PORT  LEN  INFO
    """
    colour = colour_for_proto(record["proto"])

    src = record["src_ip"]
    dst = record["dst_ip"]
    if record["src_port"]:
        src += f":{record['src_port']}"
    if record["dst_port"]:
        dst += f":{record['dst_port']}"

    info = record["info"][:55]   # Truncate long info strings for alignment

    line = (
        f"{C_DIM}#{record['no']:<6}{C_RESET}"
        f"{C_DIM}{record['time']:<14}{C_RESET}"
        f"{colour}{record['proto']:<7}{C_RESET}"
        f"{C_INFO}{src:<26} → {dst:<26}{C_RESET}"
        f"{C_DIM}{record['length']:<6}{C_RESET}"
        f"{colour}{info}{C_RESET}"
    )
    print(line)


def print_column_headers():
    """Print the column headers above the packet stream."""
    print(C_HEADER + "─" * 110)
    print(
        C_HEADER
        + f"  {'#':<6}{'TIME':<14}{'PROTO':<7}{'SOURCE':<28}{'DESTINATION':<28}{'LEN':<6}INFO"
    )
    print(C_HEADER + "─" * 110 + C_RESET)


def print_summary():
    """Print a protocol statistics summary table when the capture ends."""
    total = sum(protocol_stats.values())
    print(C_BANNER + "\n\n═" * 50)
    print(C_BANNER + "  CAPTURE SUMMARY")
    print(C_BANNER + "═" * 50 + C_RESET)
    print(C_HEADER + f"  {'PROTOCOL':<12} {'COUNT':>8}  {'SHARE':>8}")
    print(C_DIM   + "  " + "─" * 32)
    for proto, count in sorted(protocol_stats.items(), key=lambda x: -x[1]):
        pct = count / total * 100 if total else 0
        bar = "█" * int(pct / 5)
        colour = colour_for_proto(proto)
        print(colour + f"  {proto:<12} {count:>8}  {pct:>7.1f}%  {bar}")
    print(C_DIM + "  " + "─" * 32)
    print(C_HEADER + f"  {'TOTAL':<12} {total:>8}")
    if log_path:
        print(C_INFO + f"\n  [+] Packet log saved → {log_path}")
    print(C_BANNER + "═" * 50 + C_RESET + "\n")


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4: CSV LOGGING
# ══════════════════════════════════════════════════════════════════════════════

def setup_csv_logging(path):
    """
    Open a CSV file and write the header row.
    Returns (csv_writer, file_handle) so the caller can flush/close.
    """
    global csv_writer, csv_file_handle, log_path
    log_path = path
    fieldnames = ["no", "time", "proto", "src_ip", "src_port",
                  "dst_ip", "dst_port", "length", "info", "payload"]
    try:
        f = open(path, "w", newline="", encoding="utf-8")
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        csv_writer     = writer
        csv_file_handle = f
        print(C_INFO + f"  [+] Logging packets to: {path}")
        return writer, f
    except IOError as e:
        print(C_ERR + f"  [!] Cannot open log file '{path}': {e}")
        return None, None


def log_packet_to_csv(record):
    """Write a packet record dict to the CSV log (if logging is enabled)."""
    if csv_writer:
        try:
            csv_writer.writerow(record)
        except Exception:
            pass  # Never crash the sniffer due to a logging error


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5: SCAPY CALLBACK & GRACEFUL SHUTDOWN
# ══════════════════════════════════════════════════════════════════════════════

def packet_callback(pkt):
    """
    Scapy calls this function for every captured packet.
    This is the bridge between raw Scapy packets and our parser/logger.
    """
    try:
        record = parse_packet(pkt)
        print_packet_line(record)
        log_packet_to_csv(record)
    except Exception as exc:
        # Log parsing errors without crashing the entire sniffer
        print(C_ERR + f"  [!] Packet parse error: {exc}")


def graceful_shutdown(signum=None, frame=None):
    """
    Called on Ctrl+C (SIGINT) or program exit.
    Flushes + closes the CSV log and prints the summary.
    """
    print(C_ERR + "\n  [!] Stopping capture... (Ctrl+C received)")
    if csv_file_handle:
        try:
            csv_file_handle.flush()
            csv_file_handle.close()
        except Exception:
            pass
    print_summary()
    sys.exit(0)


# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6: ARGUMENT PARSING & ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def parse_args():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Network Sniffer — Windows-compatible packet capture tool",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "--iface", "-i",
        default=None,
        help="Network interface name or GUID (from --list-ifaces). Default: Scapy auto-select."
    )
    parser.add_argument(
        "--count", "-c",
        type=int,
        default=0,
        help="Number of packets to capture before auto-stopping. 0 = infinite. Default: 0."
    )
    parser.add_argument(
        "--filter", "-f",
        default="",
        help='BPF filter string, e.g. "tcp port 80" or "icmp". Default: capture all.'
    )
    parser.add_argument(
        "--log", "-l",
        default=f"capture_{datetime.datetime.now():%Y%m%d_%H%M%S}.csv",
        help="Path to output CSV log file. Default: timestamped filename."
    )
    parser.add_argument(
        "--list-ifaces", "-L",
        action="store_true",
        help="List available network interfaces and exit."
    )
    return parser.parse_args()


def check_admin():
    """
    Warn if not running as Administrator — raw capture will fail on Windows
    without elevated privileges.
    """
    try:
        import ctypes
        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
        if not is_admin:
            print(C_ERR + "\n  [!] WARNING: Not running as Administrator!")
            print(C_ERR +   "      Packet capture requires elevated privileges on Windows.")
            print(C_ERR +   "      Right-click PowerShell/CMD → 'Run as administrator'.\n")
    except Exception:
        pass  # Non-Windows or permission check failed; continue anyway


def main():
    args = parse_args()

    # Catch Ctrl+C gracefully (register before any blocking calls)
    signal.signal(signal.SIGINT, graceful_shutdown)

    print_banner()

    # ── List interfaces mode ───────────────────────────────────────────────────
    if args.list_ifaces:
        list_interfaces()
        return

    check_admin()

    # ── CSV setup ─────────────────────────────────────────────────────────────
    setup_csv_logging(args.log)

    # ── Pre-capture info ──────────────────────────────────────────────────────
    iface_display = args.iface if args.iface else "auto-select"
    count_display = f"{args.count} packets" if args.count else "∞ (Ctrl+C to stop)"
    filter_display = args.filter if args.filter else "all traffic"

    print(C_INFO + f"\n  [*] Interface : {iface_display}")
    print(C_INFO + f"  [*] Capture   : {count_display}")
    print(C_INFO + f"  [*] Filter    : {filter_display}")
    print(C_INFO + f"  [*] Log file  : {args.log}\n")

    print_column_headers()

    # ── Start Scapy sniffing ───────────────────────────────────────────────────
    # prn       = callback function for each packet
    # store     = False: don't accumulate packets in RAM (memory-safe for long runs)
    # iface     = interface to capture on (None = Scapy picks the default)
    # count     = stop after N packets (0 = infinite)
    # filter    = BPF filter applied at kernel level (very efficient)
    try:
        sniff(
            iface=args.iface or None,
            prn=packet_callback,
            store=False,
            count=args.count,
            filter=args.filter if args.filter else None,
        )
    except PermissionError:
        print(C_ERR + "\n  [!] PermissionError: Run this script as Administrator.")
        sys.exit(1)
    except OSError as e:
        if "No such device" in str(e) or "invalid" in str(e).lower():
            print(C_ERR + f"\n  [!] Interface error: {e}")
            print(C_ERR +   "      Run with --list-ifaces to see valid interface names.")
        else:
            print(C_ERR + f"\n  [!] OS Error during capture: {e}")
        sys.exit(1)
    except Exception as e:
        print(C_ERR + f"\n  [!] Unexpected error: {e}")
        traceback.print_exc()
        sys.exit(1)

    # If we reach here, sniff() finished (e.g. --count limit hit)
    graceful_shutdown()


if __name__ == "__main__":
    main()
