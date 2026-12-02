#!/usr/bin/env python3
"""Writes settings to the gateway over its serial console.

  provision.py --port /dev/ttyACM0 eth_ip=192.0.2.10 eth_mask=255.255.255.0 eth_gw=192.0.2.1 \\
      wg_ep_ip=198.51.100.1 wg_peer_pub=<router public key> metrics_ip=192.0.2.20 --genkey

The private key is generated on the board (--genkey) and never leaves it; only the public key is printed.
--setkey instead reads an existing private key from the terminal without echo and sends it over the cable.
The key is never taken from the command line or the environment, and never written to a file or a log.
time_floor is set to this machine's clock unless given, so check the clock here is right.
"""
import argparse
import getpass
import sys
import time

import serial


def command(ser, line, secret=None, wait=3.0):
    ser.reset_input_buffer()
    ser.write(line.encode() + b"\r")
    if secret is not None:
        time.sleep(0.3)
        ser.write(secret.encode() + b"\r")
    end = time.time() + wait
    out = b""
    while time.time() < end:
        out += ser.read(256)
        if out.rstrip().endswith(b"ltegw>"):
            break
    text = out.decode(errors="replace")
    lines = [l.strip() for l in text.replace("\r", "\n").split("\n")]
    # Drop the echo of what we typed, the prompt and the board's log lines.
    return [l for l in lines if l and l != line and not l.startswith("ltegw>") and not l[:2] in ("I ", "W ", "E ")]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True)
    ap.add_argument("--genkey", action="store_true", help="generate the private key on the board")
    ap.add_argument("--replace-key", action="store_true", help="with --genkey: overwrite an existing key")
    ap.add_argument("--setkey", action="store_true", help="type an existing private key (no echo)")
    ap.add_argument("--reboot", action="store_true", help="restart the board afterwards so the settings apply")
    ap.add_argument("settings", nargs="*", metavar="key=value")
    a = ap.parse_args()

    pairs = []
    for s in a.settings:
        if "=" not in s:
            sys.exit(f"not key=value: {s}")
        k, v = s.split("=", 1)
        if k in ("wg_priv", "private_key"):
            sys.exit("the private key is not accepted on the command line; use --genkey or --setkey")
        pairs.append((k, v))
    if not any(k == "time_floor" for k, _ in pairs):
        pairs.append(("time_floor", str(int(time.time()))))

    # Both control lines stay asserted: the board's reset circuit only acts when they differ, so opening does not reset it.
    ser = serial.Serial()
    ser.port, ser.baudrate, ser.timeout = a.port, 115200, 0.2
    ser.open()
    command(ser, "")

    failed = False
    for k, v in pairs:
        r = command(ser, f"set {k} {v}")
        ok = "ok" in r
        failed |= not ok
        print(f"{k}: {'ok' if ok else ' '.join(r) or 'no answer'}")
    if a.genkey:
        r = command(ser, "genkey replace" if a.replace_key else "genkey", wait=6.0)
        failed |= "ok" not in r
        print("\n".join(r))
    if a.setkey:
        key = getpass.getpass("private key (not shown): ")
        r = command(ser, "setkey", secret=key, wait=6.0)
        del key
        failed |= "ok" not in r
        print("\n".join(l for l in r if not l.startswith("private key")))
    print("\n".join(command(ser, "show")))
    if a.reboot and not failed:
        ser.write(b"reboot\r")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
