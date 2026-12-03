# ltegw

Firmware that turns a Waveshare ESP32-P4-Module-DEV-KIT into an LTE backup gateway. A router's WireGuard tunnel ends on the board's Ethernet port. What comes out of the tunnel is NATed to an Android phone tethering over USB, and the phone carries it to the mobile network.

```
router --WireGuard--> Ethernet -> [input filter] -> [WireGuard] -> [NAT] -> [DHCP/ARP] -> [RNDIS or NCM] -> USB -> phone -> LTE
                      Rust                          Rust            Rust    Rust            Rust
                                  \-> [IP stack, smoltcp]: ARP, ping, the HTTP service, NTP, and tunnel datagrams until the
                                      router's hardware address is known
```

The gateway is written in Rust. ESP-IDF is underneath for the bootloader, FreeRTOS, the Ethernet and USB host drivers, flash storage and the update slots.

## Trust model

The phone is hostile. It is a general-purpose computer that someone else may control, and it is plugged straight into the gateway. Everything the phone sends is parsed by code that is meant to survive that.

- **Rust**: everything the phone or the network can influence above the drivers. The USB tethering driver (RNDIS and NCM, chosen by what the phone presents), the adb reader, DHCP and ARP, NAT, WireGuard, the Ethernet-side IP stack (smoltcp), the HTTP service, settings, the serial console and the update logic. All of it is in `rust/`.
- **Espressif C**: ESP-IDF v6.1.1 and the `espressif/usb` host library. The USB host library enumerates the phone and parses its descriptors before any Rust sees them. The Ethernet driver handles frames from the router's side. FreeRTOS, the bootloader, flash, NVS and mbedtls are also Espressif's.
- **The shim**: `components/ltegw_rs/shim.c` is the only C of this project. It turns ESP-IDF calls into plain functions of integers and buffers, queues callbacks as events, and looks inside no packet. `shim.h` is mirrored by `rust/ltegw-fw/src/sys.rs`. For speed it also does a few things in ESP-IDF's place, each by standing in front of ESP-IDF functions at link time (see "Around the cipher"): it takes received frames from the Ethernet MAC's ring itself (four functions of the Ethernet driver), enters and leaves FreeRTOS critical sections by a shorter route (three functions of the port), syncs the data cache through the cache controller's registers (`esp_cache_msync`), copies and zeroes large blocks on the vector unit (`memcpy`, `memset`), and passes jobs between the two Rust tasks through rings of its own. The frame length it copies comes from the MAC and is bounded by the driver's buffer and the caller's. Four more functions are wrapped only to record why the board is about to restart (`abort`, a failed assertion, a failed error check, a panic).
- **Handwritten assembly**: three files for the chip's vector unit (Espressif's PIE extension), all in `components/ltegw_rs`. `chacha20_pie.S` has two entry points. One computes ChaCha20 keystream blocks: it takes a 64-byte input block and writes whole 64-byte blocks into a buffer the caller owns, both 16-byte aligned by their Rust type, and touches no other memory and no stack. The other does a whole packet: it XORs each block into the packet as it makes it, reading the input wherever it lies and writing whole blocks to a 16-byte aligned output, and hands back the first block and the one after the data; its only other memory is six saved registers on its stack. `poly1305_pie.S` absorbs Poly1305 four blocks at a time: it reads the packet's ciphertext, a table of key multiples the Rust code builds for each packet, and reads and writes the five words of the accumulator; its only other memory is its own stack frame, which it zeroes. None of them branches or addresses memory on key or data, and all zero the vector registers before they return. The ends of a message, the XOR of short ones and the tag check stay in Rust. Their output is never trusted on its own. Each of the two tasks compares them with Rust code when it starts (the keystream with the scalar code over 288 runs of 1 to 8 blocks, including counters that wrap past 2^32 - 1 and keys chosen to put the hardest operands through the unit's add; Poly1305 with the same computation written out in `rust/ltegw-aead/src/poly4.rs`, which the host tests check against the scalar code and RustCrypto, over 256 runs at every alignment of the data; the whole-packet routine against the scalar keystream over 288 runs at every alignment of its input, checking also that it writes nothing past its output) and again with fresh keys at least once a minute while they are in use. The first difference is logged as an error and counted (`lte_gw_vector_*`), and that task uses the scalar code for the rest of the boot. Short runs always use the scalar code: fewer than two keystream blocks, and Poly1305 and the whole-packet routine for messages under 384 bytes. `copy_pie.S` is a copy loop and a zero fill that the shim's `memcpy` and `memset` wrappers use in the two Rust tasks; the shim checks both against the C library at boot. All three depend on behaviour measured on revision 1.3 silicon with probe images, listed in their header comments. For revision 3 and later they are built as stubs that report "not available", and the scalar code and the C library are used.
- **Two tasks, nothing shared**: the gateway task, on core 1, owns the tunnel and everything else. The cipher worker, a second Rust task on core 0 below Espressif's driver tasks, only runs the ChaCha20-Poly1305 step of tunnel packets: the gateway writes each job (session key, counter, bytes) into a slot of a ring that the shim owns, the worker writes the result into a slot of a second ring, and the gateway uses it where it lies. A slot belongs to one task at a time, and the shim moves it between them. No Rust state is shared between the tasks. The gateway prepares and commits every packet in arrival order, so the replay window, the counters and the timers stay in one place, and packets leave in the order they came whichever core did the cipher step. A lone packet is done on the gateway's core; behind a burst both cores work. A worker that does not answer within 4 ms, or answers with something that does not fit its job, is left alone for 5 s while the gateway does the work itself; the packets it held then, three at most, are dropped (`lte_gw_worker_lost_total`).
- **No lwIP, no esp_netif.** The phone side is not a network interface at all, so there is no path from Ethernet to the phone except through the tunnel and the NAT.

Unsafe policy: every crate forbids `unsafe`, with two exceptions. `rust/ltegw-fw/src/sys.rs` is the one module of the firmware that calls the shim and the cipher's assembly routines and holds the two task entry points, and each use is listed with its reason in `rust/UNSAFE-fw.md`. `rust/ltegw-core` has an optional `c-abi` feature that exists only so the C tests can link it; it is never enabled in the firmware, and `rust/UNSAFE.md` lists every use. `make test` fails when either list disagrees with the code. Third-party crates are pinned by exact version and checksum and listed in `rust/THIRD-PARTY.md`.

## What it will and will not do

- Forwards tunnel packets to the phone and their replies back. Nothing else is forwarded.
- Accepts from Ethernet only: the tunnel (from the configured endpoint and port), ping, TCP 9105 from `metrics_ip` and `admin_ip`, and NTP replies from `ntp_ip` when one is set. Everything else is dropped before the IP stack sees it, so closed ports do not answer.
- Takes a firmware update over Ethernet from `admin_ip` only, and only an image signed with the owner's key that is not older than the running one. A new image that nobody confirms within five minutes is rolled back.
- Accepts from the phone only: DHCP replies, ARP from the gateway address, replies to flows the tunnel opened, and the status datagram (`docs/phone-telemetry.md`). Unsolicited packets are counted and dropped without an answer.
- Sends past the phone, of its own: one ICMP echo to `probe_ip` every `probe_s` seconds (44 bytes each way, about 25 KB a day at the defaults). No DNS, no NTP, no IPv6 on the tether.
- Takes a USB device for what it presents, not for its IDs: an RNDIS function (control and data interface) or a CDC NCM function. Hubs are not supported. A device that presents neither is left configured and alone, which is what a phone in charging mode looks like.
- Reads the phone's state over its adb interface once a minute: one fixed, read-only command run as the unprivileged shell user, its output parsed by the same checked parser as the status datagram. It signs in with the gateway's adb key, which the phone already trusts, and never offers a key the phone would have to approve. This is built in only when `~/.config/ltegw/phone-adb-key.pem` exists on the build machine; the key is embedded in the image and is not in the repository.
- TCP MSS is clamped to `tun_mtu - 40` in both directions.
- IPv4 only.

## Board

| Item | Value |
|---|---|
| USB socket for the phone | With jumper H3 on HOST the P4 is wired straight to one of the four USB-A sockets; the other three are dead (the on-board hub is not in the path and the firmware has no hub support). Found on the bench by trying them: the phone shows a USB connection, not just charging, in the right one. |
| USB power | One 1 A switch (DIO7003HCST5, limits at 1.1 A or more) feeds all four sockets and is always on. Plug in the phone only. |
| Supply | 5 V, 2 A or more, into either USB-C socket, the PoE header or the 5 V pins. |
| Ethernet | IP101GRI, RMII, address 1, reset GPIO51, MDC GPIO31, MDIO GPIO52. |
| Radio | The module's ESP32-C6 is held in reset by GPIO54 low from the first lines of `app_main`. |
| Chip revision | `sdkconfig.defaults` selects revisions below 3.0 (360 MHz). For a revision 3 board remove `CONFIG_ESP32P4_SELECTS_REV_LESS_V3` and run `make fullclean build`. |

## Build and flash

Needs:

- ESP-IDF v6.1.1 at `~/esp/esp-idf-v6.1.1` (or `IDF_PATH`).
- The Rust toolchain for the chip, an isolated install under `~/esp/rust` (target `riscv32imafc-unknown-none-elf`).
- A signing key at `~/.config/ltegw/update-signing-key.pem` (see Updating).

Cable in the socket marked USB TO UART.

```
make build          # builds and signs build/esp32p4-ltegw-signed.bin
make flash          # by cable; PORT=/dev/ttyACM0 by default
make monitor
```

The first build downloads the `espressif/usb` component, pinned in `main/idf_component.yml` and `dependencies.lock`.

The version number is `version-base` plus the number of commits in the git history. The board refuses an update with a lower number, so never lower `version-base` and always build from a git checkout.

## Provisioning

Settings live in NVS and are written over the serial console only. A board without complete settings stays off the network.

```
make provision ARGS="eth_ip=192.0.2.10 eth_mask=255.255.255.0 eth_gw=192.0.2.1 \
    wg_ep_ip=198.51.100.1 wg_peer_pub=<router public key> metrics_ip=192.0.2.20 --genkey --reboot"
```

`--genkey` makes the private key on the board and prints the public key, which goes into the router's peer. The private key never leaves the board. To reuse an existing key, use `--setkey`: it is typed without echo and sent over the cable, never taken from the command line, a file or the environment. The console never prints the private key.

| Key | Default | Meaning |
|---|---|---|
| `eth_ip`, `eth_mask`, `eth_gw` | none | Static Ethernet address |
| `eth_vlan` | 0 (untagged) | 802.1Q VLAN to live in on a trunk port, for example 100. Every frame sent carries the tag; frames without it are ignored before the network stack sees them |
| `wg_ep_ip`, `wg_ep_port` | none, 51844 | Router endpoint |
| `wg_port` | 51844 | Our UDP port |
| `wg_peer_pub` | none | Router public key, base64 |
| `wg_addr`, `wg_peer` | 172.31.254.2, 172.31.254.1 | Tunnel addresses. `wg_peer` is the only inner source accepted |
| `wg_keepalive` | 25 | Seconds |
| `tun_mtu` | 1340 | Must match the router's tunnel interface |
| `metrics_ip` | none | The host that may read `/metrics` |
| `admin_ip` | 0.0.0.0 (nobody) | The host that may also read `/log` and push a signed firmware update |
| `ntp_ip` | 0.0.0.0 (off) | Time source on the Ethernet side |
| `probe_ip`, `probe_s` | 1.1.1.1, 300 | LTE probe; `probe_s` 0 turns it off |
| `time_floor` | this machine's clock | Handshake timestamps start above it |

Console commands, for use by hand (`make monitor`): `show`, `set <key> <value>`, `genkey [replace]`, `setkey`, `pubkey`, `status`, `reboot`, `wipe everything`. Settings apply at the next restart.

### The handshake clock

A WireGuard responder ignores a handshake whose timestamp is not newer than the last one it accepted from that key. The board has no battery clock, so it keeps a high-water mark in flash, reserves a day ahead at a time (one write per boot and one per day) and starts every boot above everything it could have sent. Real time from `ntp_ip` only ever moves the clock forward.

- `time_floor` must be later than any timestamp the router has seen from this key. With a new key any value works. With a reused key, a correct clock on the provisioning machine is enough.
- `wipe everything` erases the mark. Provision again afterwards so `time_floor` is set to the current time.

## Updating over the network

```
make ota HOST=<board address>      # from the admin host
curl http://<board>:9105/version   # version, slot, "on trial" or "confirmed"
curl http://<board>:9105/log       # the last 16 KB of the board's log
```

- `make build` signs the image with `~/.config/ltegw/update-signing-key.pem` (RSA 3072, made once with `espsecure generate-signing-key --version 2 --scheme rsa3072`). The key is not in the repository. Whoever holds it can update the boards; keep a copy somewhere safe, because a board only accepts images signed with the key of the image it is running.
- The first image goes on by cable (`make flash`), which also writes the two-slot layout. Settings are not touched by an ordinary update.
- An uploaded image is judged twice. The gateway checks its RSA-PSS signature in Rust (`ltegw-sig`) while it streams in, against the key that signed the running image, and only an image that passes is handed to ESP-IDF, whose own check then runs as well. At every boot the Rust check is run over the running image first; if that self-test ever fails, uploads fall back to ESP-IDF's check alone, so a fault in the check cannot leave the board unable to take an update.
- Settings can be changed without the serial port by a signed image: put `key=value` lines in `settings-override.txt` beside the Makefile (never committed) and build. The change is applied only while that image is on trial and is written to storage when it is confirmed, so a change that cuts the board off is undone by the rollback.
- After an update the board runs the new image on trial, and restarts into the previous image if it is not confirmed within five minutes or if it resets for any reason. Only `GET /version` from `admin_ip` confirms it. Check `/metrics` and `/log` first; they do not confirm. An upload is refused while an image is on trial.
- Profiling images (`PROF=1`) use a 75-second trial and cannot be confirmed, even by reading `/version`. They always return to the previous image; collect their results through `/log` and `/metrics`.
- `/log` starts with the previous boot's log, kept across a restart (not across a power cut). When C code aborts or an assertion fails, the place is written there before the board restarts.
- An image with a lower version number than the running one is refused over the network. The cable can still install anything.

## Serial output

One line a minute, and on `status`:

```
eth up, usb up, tether bound (192.168.42.129), tunnel up (handshake 37 s), probe 1, flows 12, lte rx 123456 tx 65432
```

`usb down` with the phone plugged in: the phone is not tethering, or its descriptors were refused (`lte_gw_usb_rejected_total`). `tether no lease`: the lease was refused (`lte_gw_dhcp_lease_refused_total`) or the phone does not answer DHCP. `tunnel down`: see `lte_gw_tunnel_bad_source_total` and the router's peer.

## Metrics

`GET /metrics` on TCP 9105, for `metrics_ip` only. Counters start at zero on every boot.

| Metric | Meaning |
|---|---|
| `lte_gw_up` | Always 1 |
| `lte_gw_version` | Running firmware version |
| `lte_gw_usb_port_connected`, `lte_gw_usb_port_enabled`, `lte_gw_usb_port_lines`, `lte_gw_usb_driver_state` | Raw state of the USB port: something electrically attached, port enabled, data lines (1 is D+), and the driver's step (4 is up) |
| `lte_gw_uptime_seconds`, `lte_gw_reset_reason`, `lte_gw_reset_info{reason}` | Since boot, and why it booted |
| `lte_gw_collected_seconds` | Unix time; present only once `ntp_ip` has answered |
| `lte_gw_tether_up` | 1 with a DHCP lease from the phone |
| `lte_gw_lte0_rx_bytes`, `lte_gw_lte0_tx_bytes` | Ethernet frame bytes on the tether, every frame. The billing source |
| `lte_gw_usb_attaches_total` | Times the tether link came up |
| `lte_gw_tether_restarts_total` | Times the gateway reset the USB port to recover |
| `lte_gw_tunnel_handshake_age` | Seconds since the last handshake, -1 with no session |
| `lte_gw_phone_reachable` | 1 when the phone answered ARP in the last 90 s |
| `lte_probe_ok`, `lte_probe_rtt_ms` | Last LTE probe; absent before the first one |
| `lte_gw_eth_link`, `lte_gw_tunnel_up` | Link and session state |
| `lte_gw_usb_rejected_total` | Devices or descriptor sets refused |
| `lte_gw_usb_rx_bad_total` | Malformed RNDIS transfers |
| `lte_gw_usb_rx_errors_total`, `lte_gw_usb_tx_errors_total`, `lte_gw_usb_tx_dropped_total` | Transfer errors and frames not sent |
| `lte_gw_tether_rx_dropped_total` | Frames from the phone dropped before NAT |
| `lte_gw_dhcp_bad_total`, `lte_gw_dhcp_lease_refused_total`, `lte_gw_dhcp_leases_total` | DHCP replies rejected, leases refused, leases taken |
| `lte_gw_nat_flows` | Flows in the table (4096 at most) |
| `lte_gw_nat_out_bytes`, `lte_gw_nat_in_bytes` | Forwarded IP bytes |
| `lte_gw_nat_drop_total{dir}`, `lte_gw_nat_unsolicited_total`, `lte_gw_nat_fragments_total`, `lte_gw_nat_table_full_total`, `lte_gw_nat_toobig_total` | Why packets were not forwarded |
| `lte_gw_tunnel_dropped_total`, `lte_gw_tunnel_bad_source_total` | Tunnel packets refused; UDP to the tunnel port from another address |
| `lte_gw_eth_filtered_total` | Ethernet packets dropped by the input filter |
| `lte_gw_eth_rx_missed_total` | Frames the Ethernet MAC discarded because its receive ring was full: the sign of overload |
| `lte_gw_eth_rx_queue_dropped_total` | Received frames given back unread: longer than a frame may be, or marked bad by the MAC |
| `lte_gw_eth_vlan_dropped_total` | Frames ignored for not carrying `eth_vlan` |
| `lte_gw_clock_ready`, `lte_gw_clock_write_failures_total` | Handshake clock covered by flash; failed writes |
| `lte_gw_telemetry_bad_total` | Status datagrams rejected |
| `lte_gw_wg_rx_packets_total`, `lte_gw_wg_tx_packets_total` | Transport packets decrypted and encrypted |
| `lte_gw_wg_handshakes_started_total`, `lte_gw_wg_handshakes_completed_total` | Handshakes |
| `lte_gw_wg_auth_failures_total`, `lte_gw_wg_bad_inner_source_total`, `lte_gw_wg_replaced_total` | Tunnel packets that failed authentication; inner packets from another source than `wg_peer`; packets dropped because their session was replaced meanwhile |
| `lte_gw_tunnel_queue_dropped_total`, `lte_gw_tunnel_send_failed_total`, `lte_gw_udp_send_failed_total`, `lte_gw_usb_inbox_dropped_total` | Packets lost inside the gateway: no room in a queue, or a send that failed |
| `lte_gw_cipher_local_total{dir}`, `lte_gw_cipher_worker_total{dir}`, `lte_gw_cipher_window_full_total` | Cipher steps done on the gateway's core and on the worker's, and packets dropped because their direction's window was full |
| `lte_gw_worker_in_use`, `lte_gw_worker_timeouts_total`, `lte_gw_worker_late_total`, `lte_gw_worker_bad_total`, `lte_gw_worker_refused_total`, `lte_gw_worker_lost_total` | The cipher worker: taking jobs now, given up on for not answering in time, results that came after that, malformed or out-of-order results, jobs it had no room for, packets dropped because it held them when it was given up on |
| `lte_gw_sntp_answers_total` | Answers from `ntp_ip` |
| `lte_gw_loop_max_us` | The longest pass of the gateway's loop since boot |
| `lte_gw_task_stack_free_min_bytes`, `lte_gw_worker_stack_free_min_bytes` | The least stack each of the two tasks has had left |
| `lte_gw_heap_free_bytes`, `lte_gw_heap_min_free_bytes` | Heap |
| `lte_gw_cache_hit_total{bus,core}`, `lte_gw_cache_miss_total{bus,core}`, `lte_gw_cache_l2_miss_total` | The chip's own cache counters, for instruction fetches and data on each core. A miss counter counts about one for each cycle waited. See "Around the cipher" |
| `lte_gw_vector_state{core}`, `lte_gw_vector_mismatch_total{core}`, `lte_gw_vector_tests_total{core}` | The vector unit's ChaCha20 per core (0 the worker, 1 the gateway). State 0 untested, 1 in use, 2 failed a comparison (scalar for the rest of the boot), 3 not available. Comparisons with the scalar code run, and differences found |
| `lte_phone_*` | The phone's state, read over adb (or from its status datagram), present while a reading arrived in the last 3 minutes |
| `lte_gw_phone_readings_total`, `lte_gw_phone_reading_failures_total` | adb readings taken and failed attempts. After a failure the board waits five minutes |

`lte_gw_collected_seconds` needs a time source. `lte_gw_phone_reachable` means ARP, not adb. `lte_phone_network_info` carries the network code in `operator` because the readings are numbers only.

## Tests and fuzzing

No board is needed.

```
make test                          # everything below
make fuzz                          # the parsers under libFuzzer, FUZZ_SECONDS=60 each
```

`make test` runs:

- `cargo test` in each of the six crates. The `ltegw-fw` tests run the whole gateway against a simulated phone, router and admin host.
- `cargo clippy` and `cargo fmt --check` on `ltegw-fw`, clippy for the chip's target, and `rust/ltegw-fw/check-unsafe.sh`, which compares `rust/UNSAFE-fw.md` with the source.
- `make -C test/host`: C unit tests of the packet code (RNDIS, NCM, USB descriptors, DHCP and ARP, NAT, status datagram, handshake clock, adb messages), linked against the Rust library through its test-only `c-abi` feature and built with ASan and UBSan, plus a check that the C struct layouts match the Rust types.

`make fuzz` needs clang. The fuzzers in `test/host` feed random bytes to the same parsers. Host builds use `/usr/bin/cargo`; the chip build uses the toolchain under `~/esp/rust`.

## Third-party code

| Code | Version | How it is used |
|---|---|---|
| ESP-IDF | v6.1.1 | Bootloader, FreeRTOS, Ethernet and USB host drivers, NVS, OTA, mbedtls |
| `espressif/usb` (USB host library) | 1.6.1, pinned in `main/idf_component.yml` and `dependencies.lock` | Fetched by the component manager at build time |
| Rust crates | see `rust/THIRD-PARTY.md` | Compiled into the image; pinned by exact version and checksum |

Not used: Espressif's RNDIS host driver (`iot_usbh_rndis`), lwIP and its NAPT. They trust their input more than this device can.

## Layout

- `rust/`: the gateway. `ltegw-core` packet code with no platform calls (USB descriptors, RNDIS, NCM, DHCP and ARP, NAT, status datagram, handshake clock, adb messages). `ltegw-usb` the USB tethering driver. `ltegw-aead` ChaCha20-Poly1305 written for this chip's instruction set (it has no rotate instruction), checked byte for byte against the RustCrypto implementation; its keystream can come from a source the caller supplies. `ltegw-wg` WireGuard, with transport data in three steps (prepare, cipher step, commit) and the job and result messages the worker gets. `ltegw-ip` the Ethernet-side stack, input filter and HTTP service. `ltegw-app` settings, console, metrics, probe. `ltegw-sig` the check of an uploaded image's signature. `ltegw-fw` the gateway loop, the per-direction windows that keep packets in order (`pipe.rs`), the cipher worker's loop (`worker.rs`) and the board binding; builds the static library the firmware links. `rust/layout` checks C and Rust struct layouts.
- `components/ltegw_rs`: the shim, the vector unit's ChaCha20, Poly1305 and copy loop (`chacha20_pie.S`, `poly1305_pie.S`, `copy_pie.S`), the order hot code is linked in (`hot.ld`), the profile of profiling builds (`profile.c`), and the CMake that builds the Rust library and links it.

### The cipher on this chip

Measured on a revision 1.3 board, ChaCha20-Poly1305 of a 1300-byte packet takes about 160 us with the scalar Rust code and about 90 us with the vector unit; a 256-byte packet 38 and 28 us. `make build PROF=1` prints the packet figures for both cores at boot.

- The vector unit's 32-bit lane adds saturate instead of wrapping, under every setting of its configuration register. The routine adds through the signed subtract, which is exact when its operands' signs agree: it complements one operand with its top bit made equal to the other's, subtracts, and complements back. That is five instructions for each add, and the boot test includes keys that put the hardest operand pairs through it.
- [Bounded superoptimization](tools/superopt/README.md) independently recovered that five-instruction add, proved its equivalence for every 32-bit input pair, and ruled out four instructions in the recorded arithmetic grammar. The tools also search combined expressions and byte permutations. These local bounds do not establish optimality across the whole PIE instruction set; timed-out searches remain unresolved.
- [What the vector unit does on revision 1.3, measured](docs/pie-rev1.3-measured.md): every documented instruction form run on the chip, and 83,016 undocumented encodings one or two bit flips from them. None of those examined gives a wrapping add, a rotate, or a shift by an amount that does not come from the shift register. Exhaustive searches over the measured operations found no add of four instructions and exactly two of five (the one in use and its mirror image), no four-instruction `d ^ (a + b)`, and no rotation of two. The operation sets searched and what was not covered are in the document.
- It has no rotate instruction. A rotation by 16 takes the two halves of each lane apart and interleaves them the other way round (two instructions). The others shift left by per-lane amounts, right through the shift register, and OR (four). The left amounts cost nothing to fetch: the add instruction before each rotation loads them in the same cycle.
- A packet of six blocks or more is one call into the assembly: it makes each keystream block in the vector registers, XORs it with sixteen input bytes at a time and stores the result, and hands back only the first block (the Poly1305 key) and the one after the data (for a last partial block). No keystream buffer to fill, wipe and walk a word at a time: 7% less per packet. The stores need a 16-byte aligned address, so the gateway's slots and the worker's result buffer are laid out to put the cipher output on one, and a test holds them to it; anywhere else the path is simply not taken.
- Aligned input skips the byte-splice loads in that packet routine. Poly1305's carry pass reads the middle word of each odd accumulator lane directly: the lane bounds make it the exact shifted value, avoiding two loads and a merge. It also initializes QACC directly from the blocks' fixed additive term, fuses top-row and next-block loads into multiply-accumulates, and keeps two table constants in scalar registers across chunks. That removes another 27 loop instructions per 64 bytes, at the cost of three setup instructions per call. Two unconfirmed profiling boots measured 1300-byte vector seal/open at 83.2/83.3 us on core 1 and 82.6–82.7/82.1 us on core 0, versus 85.0–85.1/85.5 and 84.5–84.6/83.9–84.1 us before this last change. Both cores passed all 832 startup crypto comparisons on both boots. The original pre-optimization range was 86.3–88.0 us (best of five runs of ten calls at boot). These are cipher timings, not a new forwarding-throughput measurement.
- Its 128-bit loads and stores ignore the low four address bits. Every store goes to a 16-byte aligned buffer; packet data is read through the unit's unaligned-load idiom (an aligned load that remembers the offset, and a byte shift across two registers).
- Poly1305 is done four blocks at a time. Every number is cut into 16-bit lanes, so a block is eight lanes as it lies in the packet, and the unit's multiply-accumulate adds up lane products with rows of a table of key multiples; one carry pass in ordinary registers ends each four blocks. That is about 200 cycles for 64 bytes against 620 for the scalar code, less about 1,500 cycles to build the table for each packet, which is why short messages stay scalar.
- The processor reads and writes words at any address at full speed, which the Rust compiler does not assume for this target. The board build tells it so (an unstable compiler flag, set in `components/ltegw_rs/CMakeLists.txt` together with the crate feature `unaligned`), and the cipher then takes packet data in place instead of copying each 64-byte block to an aligned buffer and back.
- The routine runs from flash through the cache like the rest of the code: placed in the chip's zero-wait memory (SPM) it ran three times slower.

### Around the cipher

A revision 1.3 board was measured with fixed-rate 1300-byte ICMP echo payloads through WireGuard to the phone's tether address. Every reply exercises decrypt and encrypt; the router's WireGuard receive counters verify delivery, rather than counting only packets encrypted by the board. Twenty-second runs of this code, on an update that was tried and not confirmed, measured:

| Offered payload, each direction | Delivered payload, each direction | Unanswered |
|---|---|---|
| 88.4 Mbit/s | 88.396 Mbit/s | 0.005% |
| 88.6 Mbit/s | 88.582 Mbit/s | 0.029% |
| 88.8 Mbit/s | 88.629 Mbit/s | 0.210% |
| 91.0 Mbit/s | 88.652 Mbit/s | 2.580% |

The first row is 176.8 Mbit/s aggregate full duplex. Above it the limit seen was not the board: at every offered rate from 88.8 Mbit/s up, about 8,523 frames a second reached its MAC (frames answered plus frames the MAC counted as missed), which is 88.6 Mbit/s of payload, and the board answered them. Where the rest are lost between the router's port and the board's has not been established. The board refused 3 to 21 frames at its transmit ring in each run and had no worker timeouts.

For comparison, measured the same way on the same day: the code before the gateway's side of the rings went in place and the per-packet wipes were dropped delivered 85.774 Mbit/s at 85.8 offered (0.030% unanswered), 87.127 at 88.4 (1.441%) and 87.342 at 91.0 (4.020%). The original firmware delivered 79.248 at 91.0.

What was measured and done about it:

- Frames for the phone share a USB transfer when the phone's RNDIS answer allows several messages in one: up to four, each aligned as the phone asked. A frame leaves at once when no transfer is in flight, so a lone packet is never held back; frames collect only behind a transfer that is. The port holds twelve transfers for one frame and five for four. An NCM block still carries one frame.
- Two transfers of 8 KB wait for data from the phone at all times, and the phone is told it may fill them: it then packs up to five packets into one. With one transfer of 2 KB it could hand over one packet for each pass of the gateway's loop. Fewer and larger transfers also cost less: four of 4 KB carried 6% less. The price is about half a millisecond on a lone packet, which the phone holds back briefly in case more follow. Its frames are handled where they arrive, not copied aside first.
- No UDP checksums: none is checked on datagrams that arrive, and tunnel datagrams leave with the field zero, which IPv4 allows. WireGuard authenticates every tunnel datagram, and the software sum over 1400 bytes cost a twelfth of the gateway core. TCP and IP header checksums are computed and checked as before.
- Received frames are taken from the Ethernet MAC's ring by the gateway task itself. ESP-IDF's driver has a task of its own copy each frame into a buffer from the heap and hand that up; with the queue to the gateway and four cache syncs a frame that was a tenth of a core. In the shim the gateway reads the ring's descriptors through the uncached alias of internal memory (the MAC writes them behind the cache, and a few words read that way cost less than one sync) and copies the frame straight into its own buffer. The driver's task is told that no frame waits, so all it does is wake the gateway, and the MAC's receive interrupt is on only while the gateway may sleep. The driver still lays the ring out and restarts it when the link comes up, and the two keep out of each other's way with two flags. This hooks four of the driver's functions at link time, so it belongs to this ESP-IDF version: with another one the link fails instead of the board. The receive ring holds 30 frames, the driver's supported maximum; the transmit ring holds 20 to absorb reply bursts.
- Transmit descriptors use the same uncached access and reset exclusion as receive descriptors. The IP layer passes the header and ciphertext separately; each is copied directly into the DMA buffer, then the buffer is flushed before ownership is handed to the MAC. There is no intermediate whole-frame copy or descriptor cache synchronization. The offload backlog check reads only the next receive descriptor, and the gateway snapshots only the statistics it exposes.
- Poly1305 builds its per-packet table in place and accumulates its fixed term in five 32-bit words with explicit carries. Worker job storage and local padding align the cipher input as well as its output.
- Per-packet cipher state is not wiped after use: keystream, the Poly1305 key and table, padded plaintext and the packets themselves stay in the two tasks' buffers and stacks until overwritten. Wiping them cost a full-packet fill for each packet and protects only against someone who can already read the board's memory, who can read the session keys too. What is still wiped: the job header in the worker's ring, which holds the session key and is one cache line; the vector registers and stack frames of the assembly routines; and, when they are dropped, session keys, handshake secrets and the private key.
- Cache syncs for data in internal memory take a shorter path: ESP-IDF's also drops the lines from the instruction cache, checks the range twice and takes a critical section, 1400 cycles against about 220. The shim's asks the cache controller directly through its sync registers, under a lock of its own that turns the core's interrupts off for the hundred cycles it lasts. At start it checks that path against the uncached view of the same memory (a write back must reach memory, an invalidate must make the cache fetch what memory holds) and stays with the ROM's routine if anything differs.
- Copying packets between buffers was the gateway core's largest single cost. Fusing each byte splice with the next load and unrolling the loop reduced the vector copy of 1408 bytes from about 633 to 448 cycles; the C library takes about 1,630. The zero-fill loop writes eight vectors per iteration. Only a task that owns a vector context may use these (never an interrupt, and not a task with a small stack), so `memcpy` is wrapped and a copy of 256 bytes or more goes to the vector unit when the caller's stack is the gateway task's or the cipher worker's. `memset` to zero is wrapped the same way. Both keep to the main internal memory: a vector fill of a block in one of the chip's slow regions panicked the board.
- A packet each way took about forty FreeRTOS critical sections (queues, buffers, locks, the USB and Ethernet drivers), and still takes about twenty. On this chip revision the interrupt threshold is a memory-mapped register, and ESP-IDF's enter and exit change it six times, about 300 cycles. The shim's link-time replacements do the same masking with two changes, about 150 cycles. The read back after each write stays: without it the board hung in early boot.
- Where the linker puts code decides a tenth of the throughput. Each core's instruction cache is 16 KB and the code a packet runs through is several times that, so how its pieces share cache lines and sets matters: the same source measured between 4,800 and 5,600 a second depending on a few bytes added to a function that never runs. `components/ltegw_rs/hot.ld` is a linker section-ordering file that puts the sampled code first and together, densest first; `tools/hot-order.py` writes it from a profiling build's log and link map. The metrics page carries the caches' own hit and miss counters so that an image shows which kind it is.
- Tunnel datagrams go past the IP stack. They are nearly all the traffic, and the input filter has already checked everything about one that the stack would use, bar the hardware address, the header sum and the UDP length, which are checked on the spot. Datagrams to the endpoint are framed directly, byte for byte as the stack frames them, to the hardware address the endpoint's last datagram came from; when none has come for three seconds the stack sends again and finds the address out, so a router that takes the endpoint's address over is found. The stack's three copies of each datagram and its per-packet work were about a tenth of the gateway core.
- Jobs and results cross between the two cores through rings of slots in the shim with no lock. The worker borrows its input and an unpublished output slot, eliminating its two packet copies; release wipes the job's header, where the session key is, before making its slot reusable, then publishes the complete result. The gateway does the same from its side: it writes a job straight into the next input slot, which is published only when complete, and checks, commits and sends a result from the output slot it arrived in, so a packet handed to the other core is not copied on the way there or back. It keeps no second copy of a job, which is why a worker that is given up on costs the packets it held. Physical slot cursors are separate from the wrapping message counters, including for a three-slot ring. A semaphore is touched only when the reader actually sleeps. FreeRTOS's message buffer took two critical sections and two copies for each message, four messages for each packet handed off.
- Measure with a fixed offered rate. An echo flood adapts its rate to the replies and gave figures 8% apart for one image on one afternoon.

`test/host/test_worker_ring.c` includes the production queue implementation with pthread-backed synchronization. Its 50,000-job concurrent test drives both tasks' sides as the firmware does, in place, crosses the 32-bit counter wrap, checks packet ordering and alignment, and exercises output backpressure, recovery, and job-key wiping under address and undefined-behavior sanitizers.

The metrics `lte_gw_eth_tx_failed_total` and `lte_gw_ota_trial` expose transmit refusals and actual OTA trial state. Reading metrics never confirms an image. Probe tooling should require positive evidence of a confirmed boot before uploading; the absence of a trial message in a rotating log is insufficient.

`make build PROF=1` with FreeRTOS run time statistics switched on in `sdkconfig` adds `components/ltegw_rs/profile.c`: once a second each task's share of its core, and after a busy stretch the cache counters, the critical sections entered, who copied and zeroed how much on the gateway's core, and a sampling profile of both cores. Sampling is paused before clearing or dumping so printing cannot change the reported interval. `tools/profile-names.py` turns the profile into function names and `tools/hot-order.py` into `hot.ld`; regenerate that when the code a packet runs through changes much. The firmware's Rust code is built at optimisation level 3: built for size it carried a fifth less.
- `main`: the component ESP-IDF requires, with the Kconfig options for the gateway's and the worker's stacks.
- `test/host`: the C tests and fuzzers, with their headers in `test/host/include`.
- `docs/phone-telemetry.md`: the status datagram format.
- `docs/pie-rev1.3-measured.md`: what the vector unit's instructions do on revision 1.3 silicon, measured.
- `tools`: `provision.py` writes settings over serial, `serial-log.py` reads the console, `profile-names.py` names the functions in a profiling build's sampling profile, `hot-order.py` writes the link order from one, `rust-archive-for-idf.sh` is part of the build.
- `partitions.csv`, `sdkconfig.defaults`, `version-base`.

## Known limits

- Built for ESP-IDF v6.1.1 and chip revisions below 3. The shim replaces functions inside ESP-IDF's Ethernet driver and FreeRTOS port at link time and relies on how that version uses them; with another version it must be checked again, and where a function is gone the link fails. The vector assembly is for revisions below 3 only and is stubbed out otherwise.
- Espressif's USB host library and Ethernet driver are C and handle untrusted input: descriptors and transfers from the phone, frames from the network. A bug there is outside the Rust guarantees.
- The update listener and `/log` authenticate by source address only. Anyone who can send packets with the `admin_ip` or `metrics_ip` source address can reach them. Updates still need a signature.
- No flash encryption and no secure boot. Someone with the board in hand can read or replace its flash, including the WireGuard private key and the embedded adb key.
- The serial console is unauthenticated. Whoever can reach the UART can change settings and replace the key.
- Hubs are not supported, and only one phone is served at a time.
- The gateway watches the tether: a phone whose USB side works but that gives no lease, or stops answering ARP, has its port power-cycled after two minutes and then at growing intervals up to 30 minutes. A port with a device that never shows up as a session is cycled the same way after five minutes.
- Tested with Pixel phones only. Other phones may present descriptors the driver refuses.
- The USB power switch is always on and limited to 1 A for all four sockets.
