SHELL := /usr/bin/bash

IDF_PATH ?= $(HOME)/esp/esp-idf-v6.1.1
IDF_EXPORT := . $(IDF_PATH)/export.sh >/dev/null &&
PORT ?= $(firstword $(wildcard /dev/ttyACM0 /dev/ttyUSB0) /dev/ttyACM0)
BAUD ?= 921600
RUST_ENV := RUSTUP_HOME=$(HOME)/esp/rust/rustup CARGO_HOME=$(HOME)/esp/rust/cargo
CRATES := ltegw-core ltegw-usb ltegw-aead ltegw-wg ltegw-ip ltegw-app ltegw-sig ltegw-fw

.PHONY: all build ota flash monitor flash-monitor erase clean fullclean size menuconfig test fuzz provision

all: build

# The key that signs firmware for network updates. Kept outside the repository; whoever holds it can update the boards.
SIGNING_KEY ?= $(HOME)/.config/ltegw/update-signing-key.pem
SIGNED := build/esp32p4-ltegw-signed.bin
# PROF=1 builds the timing probes into /metrics (lte_gw_prof lines) and a cipher benchmark into the boot log, and
# shortens the update trial to 75 s. With FreeRTOS run time statistics switched on in sdkconfig it also logs each
# task's share of its core and a sampling profile (components/ltegw_rs/profile.c). Passed on every build so it
# never sticks.
PROF ?= 0

build:
	@touch CMakeLists.txt  # re-reads the commit count, which is the version the board compares on update
	$(IDF_EXPORT) idf.py -DLTEGW_PROF=$(PROF) build
	$(IDF_EXPORT) espsecure sign-data --version 2 --keyfile $(SIGNING_KEY) --output $(SIGNED) build/esp32p4-ltegw.bin

# Pushes the signed image to a running board from the admin host: make ota HOST=192.0.2.10
ota: build
	curl -sS -m 180 --data-binary @$(SIGNED) -H "Content-Type: application/octet-stream" http://$(HOST):9105/update

# By cable. Writes the signed image, so the board will afterwards accept network updates signed with the same key.
flash: build
	$(IDF_EXPORT) esptool --chip esp32p4 -p $(PORT) -b $(BAUD) write-flash 0x2000 build/bootloader/bootloader.bin \
		0x8000 build/partition_table/partition-table.bin 0x19000 build/ota_data_initial.bin 0x20000 $(SIGNED)

monitor:
	$(IDF_EXPORT) idf.py -p $(PORT) monitor

flash-monitor:
	$(IDF_EXPORT) idf.py -DLTEGW_PROF=$(PROF) -p $(PORT) -b $(BAUD) flash monitor

erase:
	$(IDF_EXPORT) idf.py -p $(PORT) erase-flash

size:
	$(IDF_EXPORT) idf.py size

menuconfig:
	$(IDF_EXPORT) idf.py menuconfig

clean:
	$(IDF_EXPORT) idf.py clean
	$(MAKE) -C test/host clean

fullclean:
	rm -rf build managed_components sdkconfig sdkconfig.old rust/ltegw-fw/target rust/target rust/build test/host/build

# Host tests of every crate, the gateway's lints and unsafe inventory, and the C tests of the packet core against
# the Rust library. No board needed.
test:
	for c in $(CRATES); do (cd rust/$$c && /usr/bin/cargo test --offline) || exit 1; done
	cd rust/ltegw-aead && /usr/bin/cargo test --offline --features unaligned
	cd rust/ltegw-fw && /usr/bin/cargo test --offline --features unaligned --test vector
	cd rust/ltegw-fw && /usr/bin/cargo test --offline --features prof --test gateway prof
	cd rust/ltegw-fw && /usr/bin/cargo test --offline --features prof --test vector bench
	cd rust/ltegw-fw && /usr/bin/cargo clippy --offline --all-targets -- -D warnings && /usr/bin/cargo fmt --check
	cd rust/ltegw-fw && /usr/bin/cargo clippy --offline --all-targets --features prof -- -D warnings
	cd rust/ltegw-wg && /usr/bin/cargo clippy --offline --all-targets -- -D warnings && /usr/bin/cargo fmt --check
	cd rust/ltegw-fw && for f in gateway prof; do $(RUST_ENV) $(HOME)/esp/rust/cargo/bin/cargo clippy --offline \
		--release --features $$f --target riscv32imafc-unknown-none-elf --target-dir target/board -- -D warnings \
		|| exit 1; done
	rust/ltegw-fw/check-unsafe.sh
	$(MAKE) -C test/host

fuzz:
	$(MAKE) -C test/host fuzz

# Writes settings over the serial console. The private key never leaves the board unless you type one in.
provision:
	$(IDF_EXPORT) python tools/provision.py --port $(PORT) $(ARGS)
