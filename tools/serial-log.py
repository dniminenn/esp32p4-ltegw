#!/usr/bin/env python3
"""Reads the gateway's serial console for a while without resetting the board.

  serial-log.py --port /dev/ttyACM0 --seconds 10 [--reset] [--send "status"]

--reset pulses the board's EN line first (what the flasher does), so the log starts at boot.
"""
import argparse
import sys
import time

import serial

ap = argparse.ArgumentParser()
ap.add_argument("--port", required=True)
ap.add_argument("--seconds", type=float, default=10)
ap.add_argument("--reset", action="store_true")
ap.add_argument("--send", action="append", default=[])
a = ap.parse_args()

ser = serial.Serial()
ser.port, ser.baudrate, ser.timeout = a.port, 115200, 0.2
# Both control lines stay asserted: the board's reset circuit only acts when they differ, so opening does not reset it.
ser.open()
if a.reset:
    ser.dtr = False
    time.sleep(0.2)
    ser.dtr = True
for line in a.send:
    time.sleep(0.5)
    ser.write(line.encode() + b"\r")
end = time.time() + a.seconds
while time.time() < end:
    data = ser.read(4096)
    if data:
        sys.stdout.write(data.decode(errors="replace"))
        sys.stdout.flush()
