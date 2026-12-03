# C host tests and libFuzzer harnesses of the packet parsers, linked against rust/ltegw-core through its test-only
# c-abi feature. All output goes to rust/target and rust/build.
INC := include
RUST := ../../rust
OUT := $(RUST)/build
CARGO ?= /usr/bin/cargo
CRATE := --manifest-path $(RUST)/Cargo.toml -p ltegw-core
CFLAGS := -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=undefined -I$(INC)
FUZZFLAGS := -std=c11 -O1 -g -Wall -Wextra -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -I$(INC)
FUZZ_SECONDS ?= 60

TESTS := wgclock phonetel rndis usbdesc tether nat ncm adbmsg
FUZZERS := phonetel rndis usbdesc tether nat ncm adbmsg

STATICLIB := --lib --profile hosttest --features c-abi --crate-type staticlib
LIB := $(RUST)/target/hosttest/libltegw_core.a
# The fuzzers link a second build with libFuzzer's coverage counters in the Rust code.
SANCOV := -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
	-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
	-Cllvm-args=-sanitizer-coverage-trace-compares
FUZZLIB := $(RUST)/target/sancov/hosttest/libltegw_core.a
# The prebuilt libcore carries unwind tables that name this symbol. Nothing unwinds: the library aborts on panic.
LDFLAGS := -Wl,--defsym=rust_eh_personality=0

# Compiler for the RV32 half of the layout check. That half is skipped when this cannot compile.
RV32CC ?= clang --target=riscv32-unknown-elf -march=rv32imafc -mabi=ilp32f

.PHONY: all lib fuzzlib firmware-build rust-tests layout fuzz clean \
	$(addprefix test_,$(TESTS)) $(addprefix fuzz_,$(FUZZERS))

all: firmware-build rust-tests layout $(addprefix test_,$(TESTS)) test_worker_ring

.PHONY: test_worker_ring
test_worker_ring:
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -pthread -o $(OUT)/test_worker_ring test_worker_ring.c
	$(OUT)/test_worker_ring

lib:
	$(CARGO) rustc $(CRATE) $(STATICLIB)

fuzzlib:
	RUSTFLAGS="$(SANCOV)" $(CARGO) rustc $(CRATE) $(STATICLIB) --target-dir $(RUST)/target/sancov

# What the firmware gets: no feature. Outside the ffi module the word may appear only in a lint attribute.
firmware-build:
	$(CARGO) build $(CRATE) --release
	@cd $(RUST)/ltegw-core && if grep -rn "unsafe" src/ --include=*.rs | grep -v '^src/ffi' | \
		grep -v -E '^[^:]+:[0-9]+:#!?\[[^]]*(forbid|deny|allow)\([^]]*\)\]$$'; then \
		echo "pointer code outside src/ffi"; exit 1; fi

rust-tests:
	$(CARGO) test $(CRATE)

# Struct layouts: the C compiler's numbers for the headers against the Rust types, for this machine and for RV32.
layout:
	@mkdir -p $(OUT)
	$(CC) -std=c11 -Wall -Wextra -Werror -I$(INC) -o $(OUT)/layout_host $(RUST)/layout/layout.c
	$(OUT)/layout_host > $(OUT)/layout_host.txt
	@: > $(OUT)/layout_rv32.bin
	-$(RV32CC) -std=c11 -ffreestanding -DLAYOUT_VALUES_ONLY -I$(INC) -c -o $(OUT)/layout_rv32.o \
		$(RUST)/layout/layout.c && llvm-objcopy --dump-section .ltegw_layout=$(OUT)/layout_rv32.bin $(OUT)/layout_rv32.o
	export LTEGW_LAYOUT_HOST=$(abspath $(OUT)/layout_host.txt); \
		if [ -s $(OUT)/layout_rv32.bin ]; then export LTEGW_LAYOUT_RV32=$(abspath $(OUT)/layout_rv32.bin); fi; \
		$(CARGO) test $(CRATE) --lib --features c-abi -- --ignored --nocapture c_layout_matches

# test_<name>.c as it is, linked against the Rust library.
$(addprefix test_,$(TESTS)): test_%: lib
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -o $(OUT)/$@ $@.c $(LIB) $(LDFLAGS)
	$(OUT)/$@

fuzz: $(addprefix fuzz_,$(FUZZERS))

# The corpus that grows is under rust/build; test/host/corpus is read as seeds when it is there.
$(addprefix fuzz_,$(FUZZERS)): fuzz_%: fuzzlib
	@mkdir -p $(OUT)/corpus/$*
	clang $(FUZZFLAGS) -o $(OUT)/$@ $@.c $(FUZZLIB) $(LDFLAGS)
	$(OUT)/$@ -max_total_time=$(FUZZ_SECONDS) -max_len=2048 -artifact_prefix=$(OUT)/$@- \
		$(OUT)/corpus/$* $(wildcard corpus/$*)

clean:
	$(CARGO) clean --manifest-path $(RUST)/Cargo.toml
	rm -rf ../../rust/build
