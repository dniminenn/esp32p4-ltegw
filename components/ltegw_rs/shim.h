// The C side of the Rust firmware: the only code that calls ESP-IDF for it. Plain functions of
// integers and caller-owned buffers (pointer and length, used only during the call). Every ESP-IDF object and
// callback stays in shim.c; callbacks queue events for the gateway task to fetch. Nothing received from the phone
// or the network is parsed here. Mirrored by rust/ltegw-fw/src/sys.rs; change both together.
#pragma once
#include <stddef.h>
#include <stdint.h>

// Functions that take (arg, buffer, length) return a byte count, 0 or a negative error, unless noted.

// Log. shim_log_start copies the previous boot's log from RTC memory into out and starts this boot's copy there; it
// is called first. Rust lines go to the console and the RTC copy; ESP-IDF's lines are also queued for shim_log_drain.
int32_t shim_log_start(uint32_t unused, uint8_t *out, size_t cap);
int32_t shim_log_write(uint32_t level, const uint8_t *line, size_t len);
int32_t shim_log_drain(uint32_t unused, uint8_t *out, size_t cap);

// Board.
uint64_t shim_now_us(void);
// Lets the USB host library deliver client events for up to ms; an Ethernet frame ends the wait early.
void shim_wait(uint32_t ms);
// Blocks for at least one tick, so lower-priority tasks (the idle task the watchdog checks) get to run.
void shim_sleep(uint32_t ms);
void shim_wdt_start(void);
void shim_wdt_feed(void);
uint32_t shim_heap_free(void);
uint32_t shim_heap_min_free(void);
uint32_t shim_stack_free_min(void);
uint32_t shim_stack_size(void);
int32_t shim_reset_reason(void);
void shim_restart(void);
int32_t shim_random(uint32_t unused, uint8_t *out, size_t cap);
int32_t shim_app_version(uint32_t unused, uint8_t *out, size_t cap);
int32_t shim_settings_override(uint32_t unused, uint8_t *out, size_t cap);

// Console on UART0.
int32_t shim_console_start(void);
int32_t shim_console_read(uint32_t unused, uint8_t *out, size_t cap);
int32_t shim_console_write(uint32_t unused, const uint8_t *text, size_t len);

// NVS. what = namespace (0 "ltegw", 1 "ltegw_rt") | type << 8 (1 u16, 2 u32, 3 u64, 4 blob). Integers are
// little-endian bytes. get returns the length read or -1; set returns the esp_err_t.
int32_t shim_nvs_init(void);
int32_t shim_nvs_erase(void);
int32_t shim_nvs_get(uint32_t what, const uint8_t *key, size_t key_len, uint8_t *out, size_t cap);
int32_t shim_nvs_set(uint32_t what, const uint8_t *key, size_t key_len, const uint8_t *val, size_t len);

// OTA. The image goes to the slot after the running one; shim_ota_end checks its signature (esp_err_t).
int32_t shim_ota_on_trial(void);
int32_t shim_ota_mark_valid(void);
// Marks the running image invalid and restarts into the previous one. Returns only on failure.
int32_t shim_ota_rollback(void);
int32_t shim_ota_running_label(uint32_t unused, uint8_t *out, size_t cap);
int32_t shim_ota_next_label(uint32_t unused, uint8_t *out, size_t cap);
uint32_t shim_ota_slot_size(void);
int32_t shim_ota_begin(uint32_t len);
int32_t shim_ota_write(uint32_t unused, const uint8_t *chunk, size_t len);
int32_t shim_ota_end(void);
// The version text of the image just written, unparsed.
int32_t shim_ota_next_version(uint32_t unused, uint8_t *out, size_t cap);
// SHA-256 of the key that signed the running image: 32 bytes, or -1.
int32_t shim_ota_trusted_digest(uint32_t unused, uint8_t *out, size_t cap);
uint32_t shim_ota_running_len(void);
int32_t shim_ota_running_read(uint32_t offset, uint8_t *out, size_t cap);
int32_t shim_ota_set_boot(void);
void shim_ota_abort(void);

// Ethernet, raw frames. shim_eth_start writes the 6-byte MAC and returns 6 once the port runs.
int32_t shim_eth_start(uint32_t unused, uint8_t *mac, size_t cap);
int32_t shim_eth_link(void);
int32_t shim_eth_rx(uint32_t unused, uint8_t *out, size_t cap);
int32_t shim_eth_tx(uint32_t unused, const uint8_t *frame, size_t len);
// Reads both slices during the call only; copies their concatenation to DMA memory. Keeps no pointer.
int32_t shim_eth_tx_parts(const uint8_t *head, size_t head_len, const uint8_t *body, size_t body_len);
uint32_t shim_eth_rx_dropped(void);
uint32_t shim_eth_rx_missed(void);
uint64_t shim_cache_count(uint32_t which);
// Profiling builds: copy (0) and fill (1) calls on the gateway's core by return address.
#define LTEGW_CALLERS 256
struct ltegw_caller {
	uintptr_t ra;
	uint32_t calls, bytes;
};
extern struct ltegw_caller ltegw_callers[2][LTEGW_CALLERS];
// Frames waiting for shim_eth_rx.
uint32_t shim_eth_rx_pending(void);

// USB host, one device. Every submitted transfer comes back as exactly one event.
enum { SHIM_EV_NEW_DEV = 1, SHIM_EV_GONE, SHIM_EV_CONTROL, SHIM_EV_BULK_IN, SHIM_EV_BULK_OUT, SHIM_EV_INTR };
enum { SHIM_ST_COMPLETED, SHIM_ST_STALL, SHIM_ST_ERROR, SHIM_ST_CANCELED, SHIM_ST_NO_DEVICE };
enum { SHIM_PIPE_DATA, SHIM_PIPE_ADB };

struct shim_usb_event {
	uint8_t kind;     // SHIM_EV_*
	uint8_t pipe;     // SHIM_PIPE_*, bulk events only
	uint8_t status;   // SHIM_ST_*, transfer events only
	uint8_t addr;     // SHIM_EV_NEW_DEV only
	uint16_t len;     // bytes copied to the caller's buffer
	uint16_t reserved;
};
_Static_assert(sizeof(struct shim_usb_event) == 8, "mirrored in sys.rs");
_Static_assert(offsetof(struct shim_usb_event, kind) == 0, "mirrored in sys.rs");
_Static_assert(offsetof(struct shim_usb_event, pipe) == 1, "mirrored in sys.rs");
_Static_assert(offsetof(struct shim_usb_event, status) == 2, "mirrored in sys.rs");
_Static_assert(offsetof(struct shim_usb_event, addr) == 3, "mirrored in sys.rs");
_Static_assert(offsetof(struct shim_usb_event, len) == 4, "mirrored in sys.rs");
_Static_assert(offsetof(struct shim_usb_event, reserved) == 6, "mirrored in sys.rs");

int32_t shim_usb_start(void);
// 1 with an event in ev and its data in data, 0 when none is waiting.
int32_t shim_usb_next_event(struct shim_usb_event *ev, uint8_t *data, size_t cap);
// Events waiting for shim_usb_next_event.
uint32_t shim_usb_pending(void);
int32_t shim_usb_open(uint32_t addr);
// Frees the transfers and closes the device; refused (-1) while a transfer is in flight.
int32_t shim_usb_close(void);
// vid << 16 | pid, or -1.
int64_t shim_usb_ids(void);
int32_t shim_usb_config_desc(uint32_t unused, uint8_t *out, size_t cap);
int32_t shim_usb_claim(uint32_t iface, uint32_t alt);
void shim_usb_release(uint32_t iface);
int32_t shim_usb_pipes(uint32_t pipe, uint32_t ep_in, uint32_t ep_out, uint32_t ep_notify, uint32_t mps,
		       uint32_t notify_mps);
// buf is the 8-byte setup packet followed by the OUT data; in_len is the room offered for an IN request.
int32_t shim_usb_control(uint32_t in_len, const uint8_t *buf, size_t len);
int32_t shim_usb_bulk_in(uint32_t pipe, uint32_t len);
int32_t shim_usb_bulk_out(uint32_t pipe, const uint8_t *data, size_t len);
int32_t shim_usb_interrupt_in(uint32_t len);
int32_t shim_usb_port_power(uint32_t on);
// Root port: bit 0 connected, bit 1 enabled, bits 2 and 3 the D+ and D- lines.
uint32_t shim_usb_port_status(void);
// buf holds the phone's 20-byte adb token and receives the signature: its length, or -1 without a key.
int32_t shim_adb_sign(uint32_t unused, uint8_t *buf, size_t cap);

// The cipher worker: a second Rust task (ltegw_rs_worker) pinned to core 0, and two rings of slots, one each way,
// each holding depth messages of up to msg_max bytes. Each ring has one writer and one reader; the shim only copies
// bytes. shim_worker_start returns 0 once the task runs.
int32_t shim_worker_start(uint32_t msg_max, uint32_t depth);
// Gateway task only. reserve never blocks: the next job slot and its capacity (msg_max), or NULL when there is no
// room; the slot is the caller's until commit, which publishes len bytes of it as a job (0 gives it back unused).
uint8_t *shim_worker_reserve(size_t *cap);
void shim_worker_commit(size_t len);
// Gateway task only. peek waits up to wait_ms and lends the oldest result where it lies: *len is its length and the
// returned pointer is head bytes before it, with head + *cap bytes (cap is msg_max) the caller's until done. NULL
// when none came.
uint8_t *shim_worker_peek(uint32_t wait_ms, uint32_t head, size_t *len, size_t *cap);
void shim_worker_done(void);
// Worker side: take waits up to wait_ms (UINT32_MAX for ever); give waits up to wait_ms for room, 0 or -1.
int32_t shim_worker_take(uint32_t wait_ms, uint8_t *out, size_t cap);
int32_t shim_worker_give(uint32_t wait_ms, const uint8_t *msg, size_t len);
// Least free stack the worker has had, in bytes; 0 without a worker.
// Worker task only. 1 lends distinct input/output slots until finish; -1 discards a job after output timeout;
// 0 lends nothing. The input stays unchanged, and no other task touches the unpublished output until finish.
int32_t shim_worker_lease(const uint8_t **job, size_t *len, uint8_t **result, size_t *cap, uint32_t result_wait_ms);
// Ends the lease, wipes its input and publishes len initialized output bytes (0 discards the result).
void shim_worker_finish(size_t len);
uint32_t shim_worker_stack_free(void);
// The worker's one status word for the gateway (its vector unit test results), and the last one it gave.
void shim_worker_note(uint32_t word);
uint32_t shim_worker_noted(void);
// A worker log line, newline included: to the RTC copy and queued for shim_log_drain, like ESP-IDF's lines.
int32_t shim_worker_log(uint32_t level, const uint8_t *line, size_t len);

// ChaCha20 keystream on the vector unit (chacha20_pie.S, not part of the shim): n blocks from state (16 words, block
// counter in word 12) into out, both 16-byte aligned. Returns n, or 0 when the image has no vector code for the chip
// revision it was built for.
uint32_t ltegw_chacha20_blocks(const uint32_t state[16], uint32_t out[][16], uint32_t n);
