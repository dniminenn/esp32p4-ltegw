#!/usr/bin/env python3
"""Linux-side helpers for interop.sh: UDP exchanges with the stack, and raw frames for the VLAN checks."""
import os
import socket
import struct
import sys
import time

US = "198.18.0.2"
US_MAC = bytes.fromhex("024c54450002")


def udp_echo(src, sport, dport, sizes, expect):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((src, sport))
    s.settimeout(1.0)
    ok = True
    for n in sizes:
        p = os.urandom(n)
        try:
            s.sendto(p, (US, dport))
        except OSError as e:
            print(f"  {src}:{sport} -> {dport} {n} bytes: send failed ({e})")
            ok = ok and not expect
            continue
        try:
            got, frm = s.recvfrom(4096)
            same = got == p and frm == (US, dport)
            print(f"  {src}:{sport} -> {dport} {n} bytes: echo {len(got)} bytes from {frm}, identical {same}")
            ok = ok and expect and same
        except socket.timeout:
            print(f"  {src}:{sport} -> {dport} {n} bytes: no answer")
            ok = ok and not expect
    return ok


def udp_flood(src, sport, count, size):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, sport))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.setblocking(False)
    p = os.urandom(size)
    got = 0
    sent = 0
    t0 = time.monotonic()
    while sent < count:
        try:
            s.sendto(p, (US, 51844))
            sent += 1
        except BlockingIOError:
            pass
        try:
            while True:
                s.recv(4096)
                got += 1
        except BlockingIOError:
            pass
        # Keep the stack's single-frame pipeline from being swamped: a few datagrams in flight at most.
        if sent - got > 8:
            time.sleep(0.0001)
            if time.monotonic() - t0 > 60:
                break
    s.settimeout(1.0)
    try:
        while True:
            s.recv(4096)
            got += 1
    except socket.timeout:
        pass
    dt = time.monotonic() - t0
    mbit = got * size * 8 / dt / 1e6
    print(f"  sent {sent} x {size} bytes, echoed {got} in {dt:.2f} s, {mbit:.1f} Mbit/s each way")
    return got > 0


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s > 0xFFFF:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src, proto, l4):
    s, d = socket.inet_aton(src), socket.inet_aton(US)
    if proto in (6, 17):
        at = 16 if proto == 6 else 6
        c = csum(s + d + struct.pack("!BBH", 0, proto, len(l4)) + l4)
        l4 = l4[:at] + struct.pack("!H", c) + l4[at + 2:]
    elif proto == 1:
        l4 = l4[:2] + struct.pack("!H", csum(l4)) + l4[4:]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, s, d)
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + l4


def raw_frames(iface, vid):
    """Sends ARP, ping, a SYN to 9105 from the admin address and a tunnel datagram, tagged with vid or untagged."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    # A MAC nobody owns: an answer to these frames could not be confused with traffic to Linux itself.
    mac = bytes.fromhex("020000000099")
    tag = struct.pack("!HH", 0x8100, vid) if vid is not None else b""

    def frame(dst, ethertype, payload):
        return dst + mac + tag + struct.pack("!H", ethertype) + payload

    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + socket.inet_aton("198.18.0.13") + b"\0" * 6 + socket.inet_aton(US)
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + b"untagged ping"
    syn = struct.pack("!HHIIBBHHH", 41000, 9105, 1, 0, 0x50, 0x02, 0xFFFF, 0, 0)
    udp = struct.pack("!HHHH", 51820, 51844, 8 + 16, 0) + b"tunnel datagram!"
    frames = [
        frame(b"\xff" * 6, 0x0806, arp),
        frame(US_MAC, 0x0800, ipv4("198.18.0.13", 1, icmp)),
        frame(US_MAC, 0x0800, ipv4("198.18.0.11", 6, syn)),
        frame(US_MAC, 0x0800, ipv4("198.18.0.12", 17, udp)),
    ]
    for _ in range(3):
        for f in frames:
            s.send(f)
        time.sleep(0.2)
    print(f"  sent {3 * len(frames)} frames on {iface}, vid {vid}")
    return True


def main():
    cmd = sys.argv[1]
    a = sys.argv[2:]
    if cmd == "echo":
        ok = udp_echo(a[0], int(a[1]), int(a[2]), [int(x) for x in a[3].split(",")], a[4] == "yes")
    elif cmd == "flood":
        ok = udp_flood(a[0], int(a[1]), int(a[2]), int(a[3]))
    elif cmd == "raw":
        ok = raw_frames(a[0], int(a[1]) if a[1] != "none" else None)
    else:
        sys.exit(f"unknown command {cmd}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
