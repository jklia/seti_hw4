import argparse
import ipaddress
import random
import socket
import signal
import time
import sys

import logging
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.config import conf
from scapy.supersocket import L3RawSocket
from scapy.layers.inet import IP, ICMP, UDP, TCP
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest, ICMPv6EchoReply, ICMPv6DestUnreach
from scapy.sendrecv import sr1


RANDOM_PORT = random.randint(33000, 60000)
as_cache = {}

def get_port(proto, port):
    if port is not None:
        return port
    return 33434 if proto == "udp" else 80

def format_line(ttl, ip=None, total=None, AS=""):
    if ip is None:
        return f"{ttl} *"
    line = f"{ttl} {ip} [{total:.2f} ms]"
    if AS:
        line += f" [{AS}]"
    return line

def build_icmp_packet(ip, ttl, is_ipv6):
    if is_ipv6:
        return IPv6(dst=ip, hlim=ttl) / ICMPv6EchoRequest(id=RANDOM_PORT, seq=ttl)
    return IP(dst=ip, ttl=ttl) / ICMP()

def build_udp_packet(ip, ttl, port, is_ipv6):
    if is_ipv6:
        return IPv6(dst=ip, hlim=ttl) / UDP(sport=RANDOM_PORT, dport=port)
    return IP(dst=ip, ttl=ttl) / UDP(sport=RANDOM_PORT, dport=port)

def build_tcp_packet(ip, ttl, port, is_ipv6):
    if is_ipv6:
        return IPv6(dst=ip, hlim=ttl) / TCP(sport=RANDOM_PORT, dport=port, flags="S")
    return IP(dst=ip, ttl=ttl) / TCP(sport=RANDOM_PORT, dport=port, flags="S")

def build_packet(ip, ttl, proto, port, is_ipv6):
    if proto == "icmp":
        return build_icmp_packet(ip, ttl, is_ipv6)
    if proto == "udp":
        return build_udp_packet(ip, ttl, get_port(proto, port), is_ipv6)
    return build_tcp_packet(ip, ttl, get_port(proto, port), is_ipv6)


def send_probe(packet, timeout):
    start = time.perf_counter()
    reply = sr1(packet, timeout=timeout, verbose=0)
    if reply is None:
        return None, 0
    end = time.perf_counter()
    total = (reply.time - packet.sent_time) * 1000
    if total < 0:
        total = (end - start) * 1000
    return reply, total

def is_destination_reached(reply, proto, is_ipv6):
    if proto == "icmp":
        if is_ipv6:
            return reply.haslayer(ICMPv6EchoReply)
        return reply.haslayer(ICMP) and reply[ICMP].type == 0
    if proto == "udp":
        if reply.haslayer(UDP):
            return True
        if is_ipv6:
            return reply.haslayer(ICMPv6DestUnreach) and reply[ICMPv6DestUnreach].code == 4
        return (reply.haslayer(ICMP)
                and reply[ICMP].type == 3
                and reply[ICMP].code == 3)
    return reply.haslayer(TCP)

def trace(ip, timeout, max_hops, proto, port, show_as=False, is_ipv6=False):
    for ttl in range(1, max_hops + 1):
        packet = build_packet(ip, ttl, proto, port, is_ipv6)
        reply, total_time = send_probe(packet, timeout)

        if reply is None:
            print(format_line(ttl))
            continue

        AS = get_as(reply.src, is_ipv6) if show_as else ""
        print(format_line(ttl, reply.src, total_time, AS))

        if is_destination_reached(reply, proto, is_ipv6):
            break

def whois_query(server, query, timeout=3):
    try:
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.sendall((query + "\r\n").encode())
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return ""
    return data.decode(errors="ignore")

def find_whois_server(ip):
    response = whois_query("whois.iana.org", ip)
    for line in response.splitlines():
        if line.lower().startswith("refer:"):
            return line.split(":", 1)[1].strip()
    return None

def build_whois_query(server, ip, is_ipv6):
    if server == "whois.arin.net" and not is_ipv6:
        return f"n + {ip}"
    if server in ("whois.apnic.net", "whois.ripe.net"):
        return f"-V Md5.5.7 {ip}"
    return ip

def parse_as(response):
    for line in response.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip().lower() in ("origin", "originas"):
            value = value.strip()
            if value:
                return value.split()[0].upper()
    return ""

def parse_cymru(response):
    for line in response.splitlines():
        if "|" not in line:
            continue
        first = line.split("|")[0].strip()
        if first.isdigit():
            return "AS" + first
    return ""

def get_as_cymru(ip):
    response = whois_query("whois.cymru.com", f" -v {ip}")
    return parse_cymru(response)

def get_as(ip, is_ipv6):
    if ip in as_cache:
        return as_cache[ip]

    result = ""
    if ipaddress.ip_address(ip).is_global:
        server = find_whois_server(ip)
        if server:
            response = whois_query(server, build_whois_query(server, ip, is_ipv6))
            result = parse_as(response)
        if not result:
            result = get_as_cymru(ip)

    as_cache[ip] = result
    return result

def parse_args(argv=None):
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "-t",
        type=float,
        default=2.0,
        help="таймаут ожидания ответа (по умолчанию 2с)",
    )
    parser.add_argument(
        "-p",
        type=int,
        help="порт(для tcp и udp)",
    )
    parser.add_argument(
        "-v",
        action="store_true",
        help="режим определения AS",
    )
    parser.add_argument(
        "-n",
        type=int,
        default=30,
        help="максимальное количество запросов",
    )

    parser.add_argument("ip", help="IP-адрес назначения")
    parser.add_argument("proto", choices=["tcp", "udp", "icmp"])
    return parser.parse_args(argv)


def handle_sigint(signum, frame):
    sys.exit(130)


def main(argv=None):
    args = parse_args(argv)
    signal.signal(signal.SIGINT, handle_sigint)

    try:
        ip = ipaddress.ip_address(args.ip)
    except ValueError:
        print(f"Некорректный IP-адрес: {args.ip}", file=sys.stderr)
        return 1

    if ip.version == 4 and ip.is_loopback:
        conf.L3socket = L3RawSocket

    is_ipv6 = ip.version == 6

    try:
        trace(args.ip, args.t, args.n, args.proto, args.p, args.v, is_ipv6)
    except PermissionError:
        print(
            "Ошибка доступа: требуются права root / администратора.",
            file=sys.stderr,
        )
        return 1

    return 0

if __name__ == "__main__":
    sys.exit(main())