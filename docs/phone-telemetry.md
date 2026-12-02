# Phone status datagram

The gateway reads the phone's state over adb (see the README). A phone can instead send one small UDP datagram a minute on the tether. The gateway validates it with the same parser and exports it as the `lte_phone_*` metrics. This is the format it accepts. The sender on the phone is not part of this repository.

## Transport

- UDP, destination port 9106, destination the tether's broadcast address (or 255.255.255.255), source the phone's tether address.
- One datagram at most every 10 seconds is read; the rest are ignored. Values are exported for 3 minutes after the last good one, then the `lte_phone_*` metrics disappear.
- The gateway does not listen on a socket. The datagram is picked out of the tether's frames by address and port and never reaches a network stack.

## Format

ASCII lines `key=number\n`, at most 400 bytes. The first line is `v=1`. `up` is required. Keys are lowercase letters, at most 8. Numbers are decimal, optional leading `-`, at most 10 digits. No spaces, no carriage returns, no blank lines, no repeated or unknown keys: any of those rejects the whole datagram. A value outside its range drops that one field.

| Key | Range | Metric | Source on the phone |
|---|---|---|---|
| `up` | 0 and up | `lte_phone_uptime_seconds` | `/proc/uptime` |
| `bl` | 0 to 100 | `lte_phone_battery_level` | `dumpsys battery` level |
| `bt` | -400 to 1000 | `lte_phone_battery_temp_celsius` (tenths) | temperature |
| `bv` | 2000 to 5000 | `lte_phone_battery_volts` (mV) | voltage |
| `bs` | 1 to 5 | `lte_phone_battery_charging` (1 when 2) | status |
| `bh` | 1 to 7 | `lte_phone_battery_health` | health |
| `rsrp`, `rsrq`, `rssnr` | -199 to 99 | `lte_phone_signal_*` | `CellSignalStrengthLte` |
| `heat` | 0 to 16 | `lte_phone_heater_on` (1 when above 0) | heater loops running |
| `fw` | 0 or 1 | `lte_phone_firewall_on` | A property set by the phone's own guard |
| `hard` | 0 or 1 | `lte_phone_hardened` | A property set by the phone's own guard |
| `reg` | 0 or 1 | `lte_phone_registered` | `gsm.operator.numeric` not empty |
| `plmn` | 1000 to 999999 | `lte_phone_network_info{plmn,operator}` | `gsm.operator.numeric` |
| `nt` | 0 to 30 | `lte_phone_network_info{type}`, 13 shown as LTE | 13 when `gsm.network.type` is LTE, else 0 |
| `roam` | 0 or 1 | `lte_phone_roaming` | `gsm.operator.isroaming` |

Example:

```
v=1
up=86400
bl=55
bt=182
bv=3850
bs=2
bh=2
rsrp=-108
rsrq=-12
rssnr=4
heat=0
fw=1
hard=1
reg=1
plmn=99999
nt=13
roam=0
```

## Trust

The phone is the untrusted party and the datagram is not authenticated, so a compromised phone can report anything about itself. That is all it can do with it: the parser reads at most 400 bytes, allocates nothing and writes only the fields above. Billing does not use it; `lte_gw_lte0_*_bytes` are counted by the gateway.
