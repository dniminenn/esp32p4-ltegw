// The C side of the Rust firmware; see shim.h.
// Callbacks from ESP-IDF land here and are queued: USB ones run in the gateway task (inside shim_wait), Ethernet
// frames are taken from the MAC's ring by the gateway task and link events arrive from ESP-IDF's own tasks through
// two words. The cipher worker task and the gateway task exchange copied bytes through two rings of slots.
#include "sdkconfig.h"
#include "shim.h"
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/gpio.h"
#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_cpu.h"
#include "esp_cache.h"
#include "esp_eth.h"
#include "hal/cache_ll.h"
#include "hal/emac_hal.h"
#include "hal/emac_ll.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_private/panic_internal.h"
#include "esp_random.h"
#include "esp_secure_boot.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "ltegw_rs.h"
#include "profile.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "riscv/csr_clic.h"
#include "riscv/rv_utils.h"
#include "riscv/rvruntime-frames.h"
#include "soc/cache_struct.h"
#include "soc/clic_reg.h"
#include "soc/emac_dma_struct.h"
#include "spinlock.h"
#include "soc/usb_dwc_struct.h"
#include "usb/usb_host.h"
#if LTEGW_ADB
#include "mbedtls/pk.h"
#include "psa/crypto.h"
#endif

// Waveshare ESP32-P4-Module-DEV-KIT pins, from its schematic and the module's.
#define C6_EN_GPIO 54
#define PHY_ADDR 1
#define PHY_RST_GPIO 51
#define ETH_MDC_GPIO 31
#define ETH_MDIO_GPIO 52

// --- Log ----------------------------------------------------------------------------------------------------------

// RTC-memory log layout: magic, write position, bytes used, then the ring.
#define KEEP_MAGIC 0x4c4f4731u
#define KEEP_SIZE 8192
typedef struct {
	uint32_t magic, head, len;
	char buf[KEEP_SIZE];
} keep_t;
static RTC_NOINIT_ATTR keep_t s_keep;

#define PEND_SIZE 4096
static char s_pend[PEND_SIZE];
static size_t s_pend_head, s_pend_len;
static portMUX_TYPE s_log_mux = portMUX_INITIALIZER_UNLOCKED;
static vprintf_like_t s_prev_vprintf;

// Caller holds s_log_mux.
static void keep_put(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		s_keep.buf[s_keep.head] = (char)p[i];
		s_keep.head = (s_keep.head + 1) % KEEP_SIZE;
		if (s_keep.len < KEEP_SIZE)
			s_keep.len++;
	}
}

// ESP-IDF's log lines: to the RTC copy at once, to the gateway's ring when it next drains, and on to the console.
static int tee(const char *fmt, va_list ap)
{
	char line[256];
	va_list copy;
	va_copy(copy, ap);
	int n = vsnprintf(line, sizeof(line), fmt, copy);
	va_end(copy);
	if (n > (int)sizeof(line) - 1)
		n = sizeof(line) - 1;
	if (n > 0) {
		portENTER_CRITICAL(&s_log_mux);
		keep_put((const uint8_t *)line, (size_t)n);
		for (int i = 0; i < n && s_pend_len < PEND_SIZE; i++)
			s_pend[(s_pend_head + s_pend_len++) % PEND_SIZE] = line[i];
		portEXIT_CRITICAL(&s_log_mux);
	}
	return s_prev_vprintf ? s_prev_vprintf(fmt, ap) : vprintf(fmt, ap);
}

static void vcopy_check(void);
static void sync_check(void);

int32_t shim_log_start(uint32_t unused, uint8_t *out, size_t cap)
{
	size_t n = 0;
	(void)unused;
	// Whatever the previous boot left is copied out before this boot writes over it.
	if (s_keep.magic == KEEP_MAGIC && s_keep.head < KEEP_SIZE && s_keep.len <= KEEP_SIZE) {
		size_t start = (s_keep.head + KEEP_SIZE - s_keep.len) % KEEP_SIZE;
		n = s_keep.len < cap ? s_keep.len : cap;
		for (size_t i = 0; i < n; i++)
			out[i] = (uint8_t)s_keep.buf[(start + s_keep.len - n + i) % KEEP_SIZE];
	}
	s_keep.magic = KEEP_MAGIC;
	s_keep.head = s_keep.len = 0;
	s_prev_vprintf = esp_log_set_vprintf(tee);
	ESP_LOGI("shim", "ESP-IDF %s, image built %s %s", esp_get_idf_version(), esp_app_get_description()->date,
		 esp_app_get_description()->time);
	// Here, so that the verdict lands in the log: this is the gateway task's first call.
	vcopy_check();
	sync_check();
	return (int32_t)n;
}

int32_t shim_log_write(uint32_t level, const uint8_t *line, size_t len)
{
	(void)level;
	portENTER_CRITICAL(&s_log_mux);
	keep_put(line, len);
	portEXIT_CRITICAL(&s_log_mux);
	fwrite(line, 1, len, stdout);
	return 0;
}

int32_t shim_log_drain(uint32_t unused, uint8_t *out, size_t cap)
{
	size_t n;
	(void)unused;
	portENTER_CRITICAL(&s_log_mux);
	n = s_pend_len < cap ? s_pend_len : cap;
	for (size_t i = 0; i < n; i++)
		out[i] = (uint8_t)s_pend[(s_pend_head + i) % PEND_SIZE];
	s_pend_head = (s_pend_head + n) % PEND_SIZE;
	s_pend_len -= n;
	portEXIT_CRITICAL(&s_log_mux);
	return (int32_t)n;
}

// --- Board --------------------------------------------------------------------------------------------------------

static usb_host_client_handle_t volatile s_client;

uint64_t shim_now_us(void) { return (uint64_t)esp_timer_get_time(); }

// Set while the gateway may block for USB events: only then does a received Ethernet frame need to wake it. The
// gateway raises the flag and then looks at the frame queue; the receive task queues a frame and then looks at the
// flag. Whichever comes second sees the other, so a frame is never left waiting behind a sleeping gateway.
static atomic_bool s_gw_waits;
static bool eth_frames_waiting(void);
static void eth_rx_irq(bool on);

void shim_wait(uint32_t ms)
{
	if (!s_client) {
		shim_sleep(ms);
		return;
	}
	if (ms) {
		// The interrupt goes on before the look at the ring, so a frame that arrives after the look still wakes.
		eth_rx_irq(true);
		atomic_store(&s_gw_waits, true);
		if (eth_frames_waiting())
			ms = 0;
	}
	usb_host_client_handle_events(s_client, pdMS_TO_TICKS(ms));
	atomic_store(&s_gw_waits, false);
	eth_rx_irq(false);
}

void shim_sleep(uint32_t ms) { vTaskDelay(pdMS_TO_TICKS(ms) ? pdMS_TO_TICKS(ms) : 1); }

void shim_wdt_start(void) { esp_task_wdt_add(NULL); }
void shim_wdt_feed(void) { esp_task_wdt_reset(); }
uint32_t shim_heap_free(void) { return (uint32_t)heap_caps_get_free_size(MALLOC_CAP_DEFAULT); }
uint32_t shim_heap_min_free(void) { return (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_DEFAULT); }
uint32_t shim_stack_free_min(void) { return (uint32_t)uxTaskGetStackHighWaterMark(NULL); }
uint32_t shim_stack_size(void) { return CONFIG_LTEGW_RUST_GATEWAY_STACK; }
int32_t shim_reset_reason(void) { return (int32_t)esp_reset_reason(); }
void shim_restart(void) { esp_restart(); }

int32_t shim_random(uint32_t unused, uint8_t *out, size_t cap)
{
	(void)unused;
	esp_fill_random(out, cap);
	return (int32_t)cap;
}

static int32_t text_out(const char *s, uint8_t *out, size_t cap)
{
	size_t n = strnlen(s, cap);
	memcpy(out, s, n);
	return (int32_t)n;
}

int32_t shim_app_version(uint32_t unused, uint8_t *out, size_t cap)
{
	(void)unused;
	return text_out(esp_app_get_description()->version, out, cap);
}

#if LTEGW_OVERRIDE
extern const uint8_t ovr_start[] asm("_binary_settings_override_txt_start");
extern const uint8_t ovr_end[] asm("_binary_settings_override_txt_end");
#endif

// The settings change built into this image, without the terminator the build appends. Nothing when it does not fit.
int32_t shim_settings_override(uint32_t unused, uint8_t *out, size_t cap)
{
	(void)unused;
#if LTEGW_OVERRIDE
	size_t n = (size_t)(ovr_end - ovr_start);
	if (n && ovr_start[n - 1] == 0)
		n--;
	if (n > cap)
		return 0;
	memcpy(out, ovr_start, n);
	return (int32_t)n;
#else
	(void)out;
	(void)cap;
	return 0;
#endif
}

// --- Console ------------------------------------------------------------------------------------------------------

int32_t shim_console_start(void)
{
	esp_err_t e = uart_driver_install(UART_NUM_0, 256, 0, 0, NULL, 0);
	if (e == ESP_OK)
		uart_vfs_dev_use_driver(UART_NUM_0);
	return e;
}

int32_t shim_console_read(uint32_t unused, uint8_t *out, size_t cap)
{
	(void)unused;
	int n = uart_read_bytes(UART_NUM_0, out, (uint32_t)cap, 0);
	return n < 0 ? 0 : n;
}

int32_t shim_console_write(uint32_t unused, const uint8_t *text, size_t len)
{
	(void)unused;
	fwrite(text, 1, len, stdout);
	fflush(stdout);
	return 0;
}

// --- NVS ----------------------------------------------------------------------------------------------------------

static bool nvs_key(char k[16], const uint8_t *key, size_t len)
{
	if (len == 0 || len > 15)
		return false;
	memcpy(k, key, len);
	k[len] = 0;
	return true;
}

static const char *nvs_ns(uint32_t what) { return (what & 0xff) == 1 ? "ltegw_rt" : "ltegw"; }

int32_t shim_nvs_init(void) { return nvs_flash_init(); }
int32_t shim_nvs_erase(void) { return nvs_flash_erase(); }

int32_t shim_nvs_get(uint32_t what, const uint8_t *key, size_t key_len, uint8_t *out, size_t cap)
{
	char k[16];
	nvs_handle_t h;
	esp_err_t e = ESP_ERR_INVALID_ARG;
	size_t n = cap;
	uint16_t v16;
	uint32_t v32;
	uint64_t v64;

	if (!nvs_key(k, key, key_len) || nvs_open(nvs_ns(what), NVS_READONLY, &h) != ESP_OK)
		return -1;
	switch (what >> 8) {
	case 1:
		if (cap >= (n = 2) && (e = nvs_get_u16(h, k, &v16)) == ESP_OK)
			memcpy(out, &v16, n);
		break;
	case 2:
		if (cap >= (n = 4) && (e = nvs_get_u32(h, k, &v32)) == ESP_OK)
			memcpy(out, &v32, n);
		break;
	case 3:
		if (cap >= (n = 8) && (e = nvs_get_u64(h, k, &v64)) == ESP_OK)
			memcpy(out, &v64, n);
		break;
	case 4:
		e = nvs_get_blob(h, k, out, &n);
		break;
	}
	nvs_close(h);
	return e == ESP_OK ? (int32_t)n : -1;
}

int32_t shim_nvs_set(uint32_t what, const uint8_t *key, size_t key_len, const uint8_t *val, size_t len)
{
	char k[16];
	nvs_handle_t h;
	esp_err_t e = ESP_ERR_INVALID_ARG;
	uint16_t v16;
	uint32_t v32;
	uint64_t v64;

	if (!nvs_key(k, key, key_len))
		return ESP_ERR_INVALID_ARG;
	if ((e = nvs_open(nvs_ns(what), NVS_READWRITE, &h)) != ESP_OK)
		return e;
	e = ESP_ERR_INVALID_ARG;
	switch (what >> 8) {
	case 1:
		if (len == 2) {
			memcpy(&v16, val, 2);
			e = nvs_set_u16(h, k, v16);
		}
		break;
	case 2:
		if (len == 4) {
			memcpy(&v32, val, 4);
			e = nvs_set_u32(h, k, v32);
		}
		break;
	case 3:
		if (len == 8) {
			memcpy(&v64, val, 8);
			e = nvs_set_u64(h, k, v64);
		}
		break;
	case 4:
		e = nvs_set_blob(h, k, val, len);
		break;
	}
	if (e == ESP_OK)
		e = nvs_commit(h);
	nvs_close(h);
	return e;
}

// --- OTA ----------------------------------------------------------------------------------------------------------

static const esp_partition_t *s_slot;
static esp_ota_handle_t s_ota;
static bool s_ota_open;

int32_t shim_ota_on_trial(void)
{
	esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
	esp_ota_get_state_partition(esp_ota_get_running_partition(), &st);
	return st == ESP_OTA_IMG_PENDING_VERIFY;
}

int32_t shim_ota_mark_valid(void) { return esp_ota_mark_app_valid_cancel_rollback(); }
int32_t shim_ota_rollback(void) { return esp_ota_mark_app_invalid_rollback_and_reboot(); }

int32_t shim_ota_running_label(uint32_t unused, uint8_t *out, size_t cap)
{
	(void)unused;
	return text_out(esp_ota_get_running_partition()->label, out, cap);
}

int32_t shim_ota_next_label(uint32_t unused, uint8_t *out, size_t cap)
{
	const esp_partition_t *p = esp_ota_get_next_update_partition(NULL);
	(void)unused;
	return p ? text_out(p->label, out, cap) : 0;
}

uint32_t shim_ota_slot_size(void)
{
	const esp_partition_t *p = esp_ota_get_next_update_partition(NULL);
	return p ? (uint32_t)p->size : 0;
}

int32_t shim_ota_begin(uint32_t len)
{
	if (s_ota_open)
		esp_ota_abort(s_ota);
	s_ota_open = false;
	s_slot = esp_ota_get_next_update_partition(NULL);
	if (!s_slot || len > s_slot->size)
		return ESP_ERR_INVALID_SIZE;
	// Erased as it is written: one erase of the whole image would hold the watched gateway task for seconds.
	esp_err_t e = esp_ota_begin(s_slot, OTA_WITH_SEQUENTIAL_WRITES, &s_ota);
	s_ota_open = e == ESP_OK;
	return e;
}

int32_t shim_ota_write(uint32_t unused, const uint8_t *chunk, size_t len)
{
	(void)unused;
	return s_ota_open ? esp_ota_write(s_ota, chunk, len) : ESP_ERR_INVALID_STATE;
}

int32_t shim_ota_end(void)
{
	if (!s_ota_open)
		return ESP_ERR_INVALID_STATE;
	s_ota_open = false;
	return esp_ota_end(s_ota);
}

int32_t shim_ota_next_version(uint32_t unused, uint8_t *out, size_t cap)
{
	esp_app_desc_t d;
	(void)unused;
	if (!s_slot || esp_ota_get_partition_description(s_slot, &d) != ESP_OK)
		return 0;
	return text_out(d.version, out, cap < sizeof(d.version) ? cap : sizeof(d.version));
}

// The digest of the key that signed the running image, which ESP-IDF's own update check trusts as well. 32 bytes, or
// -1 when the running image's signature blocks cannot be read.
int32_t shim_ota_trusted_digest(uint32_t unused, uint8_t *out, size_t cap)
{
	esp_image_sig_public_key_digests_t d = { 0 };
	(void)unused;
	if (cap < sizeof(d.key_digests[0]) || esp_secure_boot_get_signature_blocks_for_running_app(true, &d) != ESP_OK ||
	    d.num_digests == 0)
		return -1;
	memcpy(out, d.key_digests[0], sizeof(d.key_digests[0]));
	return (int32_t)sizeof(d.key_digests[0]);
}

// The running image as it was uploaded: its length with the sector padding and the signature sector (0 when it
// cannot be worked out), and its bytes.
uint32_t shim_ota_running_len(void)
{
	const esp_partition_t *p = esp_ota_get_running_partition();
	const esp_partition_pos_t pos = { .offset = p->address, .size = p->size };
	esp_image_metadata_t m;
	if (esp_image_get_metadata(&pos, &m) != ESP_OK || m.image_len > p->size)
		return 0;
	uint32_t len = ((m.image_len + 4095u) & ~4095u) + 4096u;
	return len <= p->size ? len : 0;
}

int32_t shim_ota_running_read(uint32_t offset, uint8_t *out, size_t cap)
{
	const esp_partition_t *p = esp_ota_get_running_partition();
	if (offset > p->size || cap > p->size - offset)
		return -1;
	return esp_partition_read(p, offset, out, cap) == ESP_OK ? (int32_t)cap : -1;
}

int32_t shim_ota_set_boot(void) { return s_slot ? esp_ota_set_boot_partition(s_slot) : ESP_ERR_INVALID_STATE; }

void shim_ota_abort(void)
{
	if (s_ota_open)
		esp_ota_abort(s_ota);
	s_ota_open = false;
}

// --- Ethernet -----------------------------------------------------------------------------------------------------

static esp_eth_handle_t s_eth;
static volatile int s_eth_link;
static volatile uint32_t s_eth_long;

// Received frames are taken from the MAC's ring by the gateway task itself. ESP-IDF's driver has a task copy each
// frame into a buffer from the heap and hand that up, which with the queue to the gateway and four cache syncs for
// each frame came to a tenth of a core. Here the driver's task only wakes the gateway, and the gateway copies a
// frame straight from the ring's buffer into its own.
//
// The descriptors are read and written through the uncached alias of internal memory: the MAC writes them behind
// the cache, and a few words read that way cost less than one cache sync. The frame's bytes are copied through the
// cache after their lines are dropped from it.
//
// The driver keeps the ring: it lays the descriptors out and restarts them when the link comes up
// (emac_esp_dma_reset), and the gateway must not walk the ring meanwhile. Each side says what it is doing and then
// looks at what the other said, in one total order, so one of the two always sees the other.
#define UNCACHED(p) ((eth_dma_rx_descriptor_t *)CACHE_LL_L2MEM_NON_CACHE_ADDR(p))
static emac_hal_context_t *s_emac_hal;
static volatile eth_dma_rx_descriptor_t *s_rx_next;
static uint32_t s_ring_busy, s_ring_reset;
static volatile uint32_t s_eth_bad;

void __real_emac_hal_set_rx_tx_desc_addr(emac_hal_context_t *hal, eth_dma_rx_descriptor_t *rx,
					 eth_dma_tx_descriptor_t *tx);
void __wrap_emac_hal_set_rx_tx_desc_addr(emac_hal_context_t *hal, eth_dma_rx_descriptor_t *rx,
					 eth_dma_tx_descriptor_t *tx)
{
	s_emac_hal = hal;
	s_rx_next = UNCACHED(rx);
	__real_emac_hal_set_rx_tx_desc_addr(hal, rx, tx);
}

void __real_emac_esp_dma_reset(void *dma);
void __wrap_emac_esp_dma_reset(void *dma)
{
	__atomic_store_n(&s_ring_reset, 1, __ATOMIC_SEQ_CST);
	while (__atomic_load_n(&s_ring_busy, __ATOMIC_SEQ_CST))
		;
	__real_emac_esp_dma_reset(dma);
	__atomic_store_n(&s_ring_reset, 0, __ATOMIC_SEQ_CST);
}

// What the driver's receive task calls after a receive interrupt to learn whether a frame waits. It is told none
// does, so it touches nothing, and the gateway is woken if it sleeps.
uint8_t *__wrap_emac_esp_dma_alloc_recv_buf(void *dma, uint32_t *size)
{
	(void)dma;
	if (s_client && atomic_load(&s_gw_waits))
		usb_host_client_unblock(s_client);
	*size = 0;
	return NULL;
}

void __wrap_emac_esp_dma_get_remain_frames(void *dma, uint32_t *remain_frames, uint32_t *free_descs)
{
	(void)dma;
	*remain_frames = 0;
	*free_descs = CONFIG_ETH_DMA_RX_BUFFER_NUM;
}

// Frames waiting in the ring, at most `max`. Only looks.
static uint32_t ring_ready(uint32_t max)
{
	volatile eth_dma_rx_descriptor_t *d = s_rx_next;
	uint32_t n = 0;
	while (d && n < max && d->RDES0.Own != EMAC_LL_DMADESC_OWNER_DMA) {
		n++;
		d = UNCACHED(d->Buffer2NextDescAddr);
	}
	return n;
}

// The next frame, copied to `out`: its length, 0 when none waits. A descriptor that is not a whole good frame of at
// most `cap` bytes is given back and counted.
static int32_t ring_take(uint8_t *out, size_t cap)
{
	int32_t got = 0;
	__atomic_store_n(&s_ring_busy, 1, __ATOMIC_SEQ_CST);
	if (!__atomic_load_n(&s_ring_reset, __ATOMIC_SEQ_CST) && s_rx_next) {
		for (int i = 0; i < CONFIG_ETH_DMA_RX_BUFFER_NUM && !got; i++) {
			volatile eth_dma_rx_descriptor_t *d = s_rx_next;
			typeof(d->RDES0) st = d->RDES0;
			if (st.Own == EMAC_LL_DMADESC_OWNER_DMA)
				break;
			uint32_t len = st.FrameLength;
			bool whole = st.FirstDescriptor && st.LastDescriptor && !st.ErrSummary && len > ETH_CRC_LEN &&
				     len - ETH_CRC_LEN <= CONFIG_ETH_DMA_BUFFER_SIZE;
			if (whole && len - ETH_CRC_LEN <= cap) {
				len -= ETH_CRC_LEN;
				void *buf = (void *)d->Buffer1Addr;
				esp_cache_msync(buf, (len + 63) & ~63u, ESP_CACHE_MSYNC_FLAG_DIR_M2C);
				memcpy(out, buf, len);
				got = (int32_t)len;
			} else if (whole) {
				s_eth_long++;
			} else {
				s_eth_bad++;
			}
			s_rx_next = UNCACHED(d->Buffer2NextDescAddr);
			d->RDES0.Own = EMAC_LL_DMADESC_OWNER_DMA;
			// The MAC stops when it finds no descriptor of its own; this starts it again.
			emac_hal_receive_poll_demand(s_emac_hal);
		}
	}
	__atomic_store_n(&s_ring_busy, 0, __ATOMIC_SEQ_CST);
	return got;
}

static bool eth_frames_waiting(void) { return ring_ready(1) != 0; }

// The MAC's receive interrupt is wanted only while the gateway may sleep: awake, the gateway looks at the ring
// itself, and an interrupt and a task switch for every frame would be for nothing. Called by the gateway task only.
// Old receive status is cleared before the interrupt goes on, so that it tells of new frames only.
static void eth_rx_irq(bool on)
{
	static bool is_on = true;
	if (on == is_on || !s_emac_hal)
		return;
	is_on = on;
	if (on) {
		emac_ll_clear_corresponding_intr(s_emac_hal->dma_regs, EMAC_LL_DMA_RECEIVE_FINISH_INTR);
		emac_ll_enable_corresponding_intr(s_emac_hal->dma_regs, EMAC_LL_DMA_RECEIVE_FINISH_INTR);
	} else {
		emac_ll_disable_corresponding_intr(s_emac_hal->dma_regs, EMAC_LL_DMA_RECEIVE_FINISH_INTR);
	}
}

// Espressif's cache sync for a piece of internal memory checks the range several times and drops the lines from the
// instruction cache as well as the data cache: about 1400 cycles, where the data cache operation alone is short.
// The Ethernet driver calls it four times for every received frame and the USB driver for every transfer. For a
// request about data in internal memory this does the data cache operation alone; anything else is passed on
// unchanged. One lock around both paths, because the cache has a single set of sync registers.
#include "esp_cache.h"
#include "esp32p4/rom/cache.h"
#include "soc/soc.h"

esp_err_t __real_esp_cache_msync(void *addr, size_t size, int flags);
// Buffers that only the USB controller ever writes: the transfers waiting for data from the phone. The USB driver
// writes the cache back over the whole buffer every time it queues one, but the cache holds nothing to write: this
// firmware only reads them, and the driver drops their lines when a transfer ends. Set by the USB part below once
// each buffer has been written back for real.
#define SYNC_SKIP 4
static volatile uintptr_t s_sync_skip[SYNC_SKIP];

// The cache controller's sync registers are one set for both cores, so a sync is done under a lock. A FreeRTOS
// critical section costs about 150 cycles here, more than the sync itself; this lock turns the core's interrupts
// off altogether, which costs two, and holds a flag the other core spins on. Nothing under it lasts longer than a
// sync.
static uint32_t s_sync_held;
static inline uint32_t __attribute__((always_inline)) sync_lock(void)
{
	uint32_t ms = RV_CLEAR_CSR(mstatus, MSTATUS_MIE);
	while (__atomic_exchange_n(&s_sync_held, 1, __ATOMIC_ACQUIRE))
		;
	return ms;
}
static inline void __attribute__((always_inline)) sync_unlock(uint32_t ms)
{
	__atomic_store_n(&s_sync_held, 0, __ATOMIC_RELEASE);
	RV_SET_CSR(mstatus, ms & MSTATUS_MIE);
}

// One data cache operation on whole lines of internal memory, asked of the cache controller directly. The caller
// holds the lock.
static bool s_sync_direct;
static inline void __attribute__((always_inline)) sync_direct(uint32_t op, uintptr_t a, size_t n)
{
	while (!CACHE.sync_ctrl.sync_done)
		;
	CACHE.sync_map.val = CACHE_MAP_L1_DCACHE;
	CACHE.sync_addr.val = a;
	CACHE.sync_size.val = n;
	CACHE.sync_ctrl.val = op;
	while (!CACHE.sync_ctrl.sync_done)
		;
}

esp_err_t IRAM_ATTR __wrap_esp_cache_msync(void *addr, size_t size, int flags)
{
	const int dirs = ESP_CACHE_MSYNC_FLAG_DIR_C2M | ESP_CACHE_MSYNC_FLAG_DIR_M2C;
	uintptr_t a = (uintptr_t)addr;
	bool out = (flags & ESP_CACHE_MSYNC_FLAG_DIR_M2C) == 0;
	if (out && a)
		for (int i = 0; i < SYNC_SKIP; i++)
			if (s_sync_skip[i] == a)
				return ESP_OK;
	// A write back may always cover whole lines, which is all the flag for unaligned requests asks for.
	size_t n = size;
	int f = flags;
	if (out && (flags & ESP_CACHE_MSYNC_FLAG_UNALIGNED) && size != 0 && size <= UINT32_MAX - 64 - a) {
		n = ((a + size + 63) & ~(uintptr_t)63) - (a & ~(uintptr_t)63);
		a &= ~(uintptr_t)63;
		f &= ~ESP_CACHE_MSYNC_FLAG_UNALIGNED;
	}
	bool lean = a >= SOC_DRAM_LOW && a < SOC_DRAM_HIGH && n != 0 && n <= SOC_DRAM_HIGH - a && a % 64 == 0 &&
		    n % 64 == 0 && (f & ~(dirs | ESP_CACHE_MSYNC_FLAG_TYPE_DATA)) == 0 && (f & dirs) != dirs;
	esp_err_t e = ESP_OK;
	uint32_t ms = sync_lock();
	if (!lean)
		e = __real_esp_cache_msync(addr, size, flags);
	else if (s_sync_direct)
		sync_direct(out ? CACHE_SYNC_WRITEBACK : CACHE_SYNC_INVALIDATE, a, n);
	else
		// The ROM's own last step, through the table the ROM calls it by: the request is already whole cache
		// lines of internal memory, which is all the steps before it would establish.
		rom_cache_internal_table_ptr->sync_cache_items(
			0, out ? CACHE_SYNC_WRITEBACK : CACHE_SYNC_INVALIDATE, CACHE_MAP_L1_DCACHE, a, n);
	sync_unlock(ms);
	return e;
}

// Whether the cache controller does what sync_direct asks of it, seen from the other side of the cache: the
// uncached alias of the same memory shows what is really in it. A write back must make memory match the cache, and
// an invalidate must make the cache fetch what memory holds. Each case first makes sure the cache and memory do
// differ, or it would prove nothing. Then the two ways are timed.
static void sync_check(void)
{
	enum { ROOM = 2048 };
	uint8_t *c = heap_caps_aligned_alloc(64, ROOM, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
	if (!c)
		return;
	volatile uint8_t *u = (volatile uint8_t *)CACHE_LL_L2MEM_NON_CACHE_ADDR(c);
	volatile uint8_t *cv = c;
	unsigned good = 0, bad = 0, moot = 0;
	static const uint16_t sizes[] = { 64, 128, 320, 1536, ROOM };
	for (unsigned k = 0; k < 40; k++) {
		size_t n = sizes[k % 5];
		uint8_t v = (uint8_t)(0x10 + k);
		uint32_t ms = sync_lock();
		// Write back: the cache holds v, memory an older value.
		memset(c, v, n);
		bool differs = u[0] != v && u[n - 1] != v;
		sync_direct(CACHE_SYNC_WRITEBACK, (uintptr_t)c, n);
		bool wrote = true;
		for (size_t i = 0; i < n; i += 61)
			wrote &= u[i] == v;
		wrote &= u[n - 1] == v;
		// Invalidate: memory gets a newer value behind the cache.
		uint8_t w = (uint8_t)~v;
		for (size_t i = 0; i < n; i++)
			u[i] = w;
		bool stale = cv[0] == v && cv[n - 1] == v;
		sync_direct(CACHE_SYNC_INVALIDATE, (uintptr_t)c, n);
		bool fresh = true;
		for (size_t i = 0; i < n; i += 61)
			fresh &= cv[i] == w;
		fresh &= cv[n - 1] == w;
		sync_unlock(ms);
		if (!wrote || !fresh)
			bad++;
		else if (differs && stale)
			good++;
		else
			moot++;
	}
	uint32_t t[5];
	for (int j = 0; j < 4; j++) {
		size_t n = j & 1 ? 1536 : 64;
		uint32_t ms = sync_lock();
		uint32_t t0 = rv_utils_get_cycle_count();
		for (int i = 0; i < 16; i++) {
			if (j < 2)
				rom_cache_internal_table_ptr->sync_cache_items(0, CACHE_SYNC_INVALIDATE, CACHE_MAP_L1_DCACHE,
									       (uintptr_t)c, n);
			else
				sync_direct(CACHE_SYNC_INVALIDATE, (uintptr_t)c, n);
		}
		t[j] = (rv_utils_get_cycle_count() - t0) / 16;
		sync_unlock(ms);
	}
	s_sync_direct = bad == 0 && good >= 30;
	// And a whole call as a driver makes it.
	esp_err_t (*volatile whole)(void *, size_t, int) = esp_cache_msync;
	uint32_t t0 = rv_utils_get_cycle_count();
	for (int i = 0; i < 16; i++)
		whole(c, 1536, ESP_CACHE_MSYNC_FLAG_DIR_M2C);
	t[4] = (rv_utils_get_cycle_count() - t0) / 16;
	free(c);
	ESP_LOGI("shim", "cache sync by its registers %s (%u runs right, %u wrong, %u proved nothing); 64 and 1536 bytes "
			 "in %u and %u cycles, the ROM's %u and %u, a whole call %u",
		 s_sync_direct ? "in use" : "NOT used", good, bad, moot, (unsigned)t[2], (unsigned)t[3], (unsigned)t[0],
		 (unsigned)t[1], (unsigned)t[4]);
}

static void on_eth(void *arg, esp_event_base_t base, int32_t id, void *data)
{
	(void)arg;
	(void)base;
	(void)data;
	if (id == ETHERNET_EVENT_CONNECTED)
		s_eth_link = 1;
	else if (id == ETHERNET_EVENT_DISCONNECTED)
		s_eth_link = 0;
}

// Runs fn on core 0 and waits for it. A driver's interrupt and tasks stay on the core that installed it, and core 1
// belongs to the gateway task: every cycle the drivers take there is taken from decrypting packets.
struct on_core0 {
	void (*fn)(void *);
	void *arg;
	TaskHandle_t waiter;
};

static void on_core0_task(void *a)
{
	struct on_core0 *j = a;
	j->fn(j->arg);
	xTaskNotifyGive(j->waiter);
	vTaskDelete(NULL);
}

static void on_core0(void (*fn)(void *), void *arg)
{
	struct on_core0 j = { fn, arg, xTaskGetCurrentTaskHandle() };
	if (xTaskCreatePinnedToCore(on_core0_task, "setup0", 6144, &j, 6, NULL, 0) == pdPASS)
		ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
	else
		fn(arg);
}

struct eth_start {
	uint8_t *mac;
	int32_t ret;
};

static int32_t eth_start(uint8_t *mac)
{
	eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
	eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
	eth_esp32_emac_config_t emac_cfg = ETH_ESP32_EMAC_DEFAULT_CONFIG();
	esp_err_t e;

	// The receive task stays on the installing core too.
	mac_cfg.flags |= ETH_MAC_FLAG_PIN_TO_CORE;
	phy_cfg.phy_addr = PHY_ADDR;
	phy_cfg.reset_gpio_num = PHY_RST_GPIO;
	emac_cfg.smi_gpio.mdc_num = ETH_MDC_GPIO;
	emac_cfg.smi_gpio.mdio_num = ETH_MDIO_GPIO;
	esp_eth_mac_t *m = esp_eth_mac_new_esp32(&emac_cfg, &mac_cfg);
	esp_eth_phy_t *phy = esp_eth_phy_new_generic(&phy_cfg);
	if (!m || !phy)
		return -1;
	esp_eth_config_t cfg = ETH_DEFAULT_CONFIG(m, phy);
	// The driver posts its link changes to the default event loop and refuses to start without one.
	e = esp_event_loop_create_default();
	if (e != ESP_OK && e != ESP_ERR_INVALID_STATE)
		return -1;
	if (esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, on_eth, NULL) != ESP_OK)
		return -1;
	if (esp_eth_driver_install(&cfg, &s_eth) != ESP_OK) {
		s_eth = NULL;
		return -1;
	}
	if (esp_eth_start(s_eth) != ESP_OK)
		return -1;
	if (esp_eth_ioctl(s_eth, ETH_CMD_G_MAC_ADDR, mac) != ESP_OK)
		return -1;
	return 6;
}

static void eth_start_job(void *a)
{
	struct eth_start *j = a;
	j->ret = eth_start(j->mac);
}

int32_t shim_eth_start(uint32_t unused, uint8_t *mac, size_t cap)
{
	struct eth_start j = { mac, -1 };
	(void)unused;
	if (s_eth || cap < 6)
		return -1;
	on_core0(eth_start_job, &j);
	return j.ret;
}

int32_t shim_eth_link(void) { return s_eth_link; }
uint32_t shim_eth_rx_dropped(void) { return s_eth_long + s_eth_bad; }

// The caches' own counters of hits and misses, by bus: instruction bus 0 and 1 are the two cores' fetches, data
// bus 0 and 1 their loads and stores; L1 is in front of everything, L2 behind it in front of the flash. A miss
// counter counts about one per cycle waited. They are 32 bits wide and a busy core fills its hit counter in twelve
// seconds, so a timer adds them up and clears them twice a second. Where the linker puts code moves the board's
// capacity by a tenth, and these are how an image shows which kind it is.
static uint64_t s_cache[12];

static void cache_take(void *arg)
{
	uint32_t c[12];
	(void)arg;
	c[0] = CACHE.l1_ibus0_acs_hit_cnt.val;
	c[1] = CACHE.l1_ibus0_acs_miss_cnt.val;
	c[2] = CACHE.l1_ibus1_acs_hit_cnt.val;
	c[3] = CACHE.l1_ibus1_acs_miss_cnt.val;
	c[4] = CACHE.l1_dbus0_acs_hit_cnt.val;
	c[5] = CACHE.l1_dbus0_acs_miss_cnt.val;
	c[6] = CACHE.l1_dbus1_acs_hit_cnt.val;
	c[7] = CACHE.l1_dbus1_acs_miss_cnt.val;
	c[8] = CACHE.l2_ibus0_acs_miss_cnt.val;
	c[9] = CACHE.l2_ibus1_acs_miss_cnt.val;
	c[10] = CACHE.l2_dbus0_acs_miss_cnt.val;
	c[11] = CACHE.l2_dbus1_acs_miss_cnt.val;
	// Clear (bits 16 up) and keep counting on the two instruction and the two data buses in use.
	CACHE.l1_cache_acs_cnt_ctrl.val = (0x33u << 16) | 0x33;
	CACHE.l2_cache_acs_cnt_ctrl.val = (0x33u << 16) | 0x33;
	for (int i = 0; i < 12; i++)
		s_cache[i] += c[i];
}

static void cache_counts_start(void)
{
	static esp_timer_handle_t t;
	const esp_timer_create_args_t a = { .callback = cache_take, .name = "cachecnt" };
	cache_take(NULL);
	if (esp_timer_create(&a, &t) == ESP_OK)
		esp_timer_start_periodic(t, 500000);
}

// Counter `which` in the order above. Read twice: the timer's task may be adding to it on the other core.
uint64_t shim_cache_count(uint32_t which)
{
	uint64_t a, b;
	if (which >= 12)
		return 0;
	do {
		a = s_cache[which];
		b = s_cache[which];
	} while (a != b);
	return a;
}

// Frames the MAC itself threw away because the driver had not emptied its receive ring: no code sees those. The
// register clears when read.
uint32_t shim_eth_rx_missed(void)
{
	static uint32_t total;
	uint32_t v = EMAC_DMA.dmamissedfr.val;
	total += (v & 0xffff) + ((v >> 17) & 0x7ff);
	return total;
}
uint32_t shim_eth_rx_pending(void) { return ring_ready(CONFIG_ETH_DMA_RX_BUFFER_NUM); }

int32_t shim_eth_rx(uint32_t unused, uint8_t *out, size_t cap)
{
	(void)unused;
	return ring_take(out, cap);
}

int32_t shim_eth_tx(uint32_t unused, const uint8_t *frame, size_t len)
{
	(void)unused;
	// The driver copies the frame into its DMA buffers before it returns and does not write to it.
	return s_eth && esp_eth_transmit(s_eth, (void *)frame, len) == ESP_OK ? 0 : -1;
}

// --- USB host -----------------------------------------------------------------------------------------------------

// Outgoing data transfers: small ones for one frame, large ones for several. The same numbers as the Rust driver's.
#define NOUT_SMALL 12
#define NOUT_LARGE 5
#define NOUT (NOUT_SMALL + NOUT_LARGE)
#define CTRL_BUF (8 + CONFIG_USB_HOST_CONTROL_TRANSFER_MAX_SIZE)
// Transfers kept waiting for data from the phone, and what each holds. The same numbers as the Rust driver's.
#define NIN 2
_Static_assert(NIN <= SYNC_SKIP, "a slot for each");
#define DATA_IN 8192
#define NOTIFY_BUF 64
#define OUT_SMALL_BUF 1664
#define OUT_BUF 6656
#define ADB_IN 4096
#define ADB_OUT 1024
#define EVQ 64

// Every transfer, by index; the index is also the transfer's context. A busy transfer is never touched or freed, and
// a transfer stays busy until its completion has been fetched, because the queued event points into its buffer.
enum { T_CTRL, T_NOTIFY, T_IN_ADB, T_OUT_ADB, T_IN0, T_OUT0 = T_IN0 + NIN, T_COUNT = T_OUT0 + NOUT };

static usb_device_handle_t s_dev;
// The device close failed and s_dev is still held; only the next open may retry it.
static bool s_dev_stale;
// When a device last vanished or was closed.
static int64_t s_quiet_since;
static usb_transfer_t *s_t[T_COUNT];
static bool s_busy[T_COUNT];
// Filled by the callbacks, which run inside shim_wait in the gateway task; no lock needed.
static struct {
	struct shim_usb_event ev;
	usb_transfer_t *t;
} s_evq[EVQ];
static unsigned s_evq_head, s_evq_len;

static bool push(uint8_t kind, uint8_t pipe, usb_transfer_t *t, uint8_t addr)
{
	uint8_t st = SHIM_ST_ERROR;
	// Outstanding transfers (at most 4 + NIN + NOUT) and client messages (8) together stay below EVQ.
	if (s_evq_len == EVQ) {
		ESP_LOGE("shim", "usb event queue full");
		return false;
	}
	if (t) {
		switch (t->status) {
		case USB_TRANSFER_STATUS_COMPLETED: st = SHIM_ST_COMPLETED; break;
		case USB_TRANSFER_STATUS_STALL: st = SHIM_ST_STALL; break;
		case USB_TRANSFER_STATUS_CANCELED: st = SHIM_ST_CANCELED; break;
		case USB_TRANSFER_STATUS_NO_DEVICE: st = SHIM_ST_NO_DEVICE; break;
		default: break;
		}
	}
	unsigned i = (s_evq_head + s_evq_len++) % EVQ;
	s_evq[i].ev = (struct shim_usb_event){ .kind = kind, .pipe = pipe, .status = st, .addr = addr };
	s_evq[i].t = t;
	return true;
}

static void client_cb(const usb_host_client_event_msg_t *msg, void *arg)
{
	(void)arg;
	if (msg->event == USB_HOST_CLIENT_EVENT_NEW_DEV)
		push(SHIM_EV_NEW_DEV, 0, NULL, msg->new_dev.address);
	else if (msg->event == USB_HOST_CLIENT_EVENT_DEV_GONE) {
		s_quiet_since = esp_timer_get_time();
		push(SHIM_EV_GONE, 0, NULL, 0);
	}
}

static void transfer_cb(usb_transfer_t *t)
{
	int i = (int)(intptr_t)t->context;
	bool queued;
	switch (i) {
	case T_CTRL: queued = push(SHIM_EV_CONTROL, 0, t, 0); break;
	case T_NOTIFY: queued = push(SHIM_EV_INTR, 0, t, 0); break;
	case T_IN_ADB: queued = push(SHIM_EV_BULK_IN, SHIM_PIPE_ADB, t, 0); break;
	case T_OUT_ADB: queued = push(SHIM_EV_BULK_OUT, SHIM_PIPE_ADB, t, 0); break;
	default: queued = push(i < T_OUT0 ? SHIM_EV_BULK_IN : SHIM_EV_BULK_OUT, SHIM_PIPE_DATA, t, 0); break;
	}
	if (!queued)
		s_busy[i] = false;
}

static void lib_task(void *arg)
{
	(void)arg;
	for (;;)
		usb_host_lib_handle_events(portMAX_DELAY, NULL);
}

struct usb_install {
	const usb_host_config_t *cfg;
	esp_err_t *ret;
};

static void usb_install_job(void *a)
{
	struct usb_install *j = a;
	*j->ret = usb_host_install(j->cfg);
}

int32_t shim_usb_start(void)
{
	// No enumeration filter: the gateway judges a device by its configuration descriptor, not its IDs.
	const usb_host_config_t hc = { .intr_flags = ESP_INTR_FLAG_LEVEL1 };
	const usb_host_client_config_t cc = {
		.is_synchronous = false,
		.max_num_event_msg = 8,
		.async = { .client_event_callback = client_cb },
	};
	usb_host_client_handle_t c;
	esp_err_t e = ESP_FAIL;
	struct usb_install j = { &hc, &e };
	on_core0(usb_install_job, &j);
	if (e != ESP_OK)
		return e;
	if (xTaskCreatePinnedToCore(lib_task, "usb_lib", 4096, NULL, 10, NULL, 0) != pdPASS)
		return ESP_ERR_NO_MEM;
	if ((e = usb_host_client_register(&cc, &c)) == ESP_OK)
		s_client = c;
	return e;
}

int32_t shim_usb_next_event(struct shim_usb_event *ev, uint8_t *data, size_t cap)
{
	if (!s_evq_len)
		return 0;
	*ev = s_evq[s_evq_head].ev;
	usb_transfer_t *t = s_evq[s_evq_head].t;
	s_evq_head = (s_evq_head + 1) % EVQ;
	s_evq_len--;
	const uint8_t *src = NULL;
	int n = 0, room = 0;
	if (t && ev->kind == SHIM_EV_CONTROL && (t->data_buffer[0] & 0x80)) {
		src = t->data_buffer + 8;
		n = t->actual_num_bytes - 8;
		room = (int)t->data_buffer_size - 8;
	} else if (t && (ev->kind == SHIM_EV_BULK_IN || ev->kind == SHIM_EV_INTR)) {
		src = t->data_buffer;
		n = t->actual_num_bytes;
		room = (int)t->data_buffer_size;
	}
	if (n < 0)
		n = 0;
	// Never past the transfer's own buffer, whatever length the driver reports, nor past the caller's.
	if (n > room || (size_t)n > cap || n > UINT16_MAX) {
		n = 0;
		ev->status = SHIM_ST_ERROR;
	}
	if (n)
		memcpy(data, src, (size_t)n);
	ev->len = (uint16_t)n;
	if (t)
		s_busy[(int)(intptr_t)t->context] = false;
	return 1;
}

static bool alloc(int i, size_t size, uint8_t ep)
{
	if (s_t[i])
		return false;
	if (usb_host_transfer_alloc(size, 0, &s_t[i]) != ESP_OK) {
		s_t[i] = NULL;
		return false;
	}
	s_t[i]->device_handle = s_dev;
	s_t[i]->bEndpointAddress = ep;
	s_t[i]->callback = transfer_cb;
	s_t[i]->context = (void *)(intptr_t)i;
	return true;
}

// Copies data (if any) into transfer i and submits num_bytes. Refused while the transfer is in flight.
static int32_t submit(int i, const uint8_t *data, size_t len, int num_bytes)
{
	usb_transfer_t *t = s_t[i];
	if (!t || s_busy[i] || len > t->data_buffer_size || num_bytes <= 0 || (size_t)num_bytes > t->data_buffer_size)
		return -1;
	if (len)
		memcpy(t->data_buffer, data, len);
	t->num_bytes = num_bytes;
	esp_err_t e = i == T_CTRL ? usb_host_transfer_submit_control(s_client, t) : usb_host_transfer_submit(t);
	if (e != ESP_OK)
		return -1;
	s_busy[i] = true;
	return 0;
}

int32_t shim_usb_close(void)
{
	s_quiet_since = esp_timer_get_time();
	for (int i = 0; i < T_COUNT; i++)
		if (s_busy[i])
			return -1;
	for (int i = 0; i < SYNC_SKIP; i++)
		s_sync_skip[i] = 0;
	for (int i = 0; i < T_COUNT; i++) {
		if (s_t[i])
			usb_host_transfer_free(s_t[i]);
		s_t[i] = NULL;
	}
	// The transfers above are idle, so freeing them is safe whether or not the close succeeds.
	if (s_dev) {
		if (usb_host_device_close(s_client, s_dev) != ESP_OK) {
			s_dev_stale = true;
			return -1;
		}
		s_dev = NULL;
	}
	s_dev_stale = false;
	return 0;
}

uint32_t shim_usb_pending(void) { return s_evq_len; }

int32_t shim_usb_open(uint32_t addr)
{
	const usb_device_desc_t *dd;
	if (!s_client || addr == 0 || addr > 127)
		return -1;
	if (s_dev && (!s_dev_stale || shim_usb_close() != 0))
		return -1;
	if (usb_host_device_open(s_client, (uint8_t)addr, &s_dev) != ESP_OK) {
		s_dev = NULL;
		return -1;
	}
	// Only the packet sizes the specification allows for endpoint zero.
	if (usb_host_get_device_descriptor(s_dev, &dd) != ESP_OK ||
	    (dd->bMaxPacketSize0 != 8 && dd->bMaxPacketSize0 != 16 && dd->bMaxPacketSize0 != 32 &&
	     dd->bMaxPacketSize0 != 64)) {
		shim_usb_close();
		return -1;
	}
	if (!alloc(T_CTRL, CTRL_BUF, 0)) {
		shim_usb_close();
		return -1;
	}
	return 0;
}

int64_t shim_usb_ids(void)
{
	const usb_device_desc_t *d;
	if (!s_dev || usb_host_get_device_descriptor(s_dev, &d) != ESP_OK)
		return -1;
	return (int64_t)d->idVendor << 16 | d->idProduct;
}

int32_t shim_usb_config_desc(uint32_t unused, uint8_t *out, size_t cap)
{
	const usb_config_desc_t *c;
	(void)unused;
	if (!s_dev || usb_host_get_active_config_descriptor(s_dev, &c) != ESP_OK)
		return 0;
	// Never past the block the library allocated, whatever wTotalLength says.
	size_t blk = c ? heap_caps_get_allocated_size((void *)c) : 0;
	if (blk < sizeof(*c))
		return 0;
	size_t n = c->wTotalLength;
	if (n > blk)
		n = blk;
	if (n > cap)
		n = cap;
	memcpy(out, c, n);
	return (int32_t)n;
}

int32_t shim_usb_claim(uint32_t iface, uint32_t alt)
{
	if (!s_dev || iface > 255 || alt > 255)
		return -1;
	return usb_host_interface_claim(s_client, s_dev, (uint8_t)iface, (uint8_t)alt) == ESP_OK ? 0 : -1;
}

void shim_usb_release(uint32_t iface)
{
	if (s_dev && iface <= 255)
		usb_host_interface_release(s_client, s_dev, (uint8_t)iface);
}

int32_t shim_usb_pipes(uint32_t pipe, uint32_t ep_in, uint32_t ep_out, uint32_t ep_notify, uint32_t mps,
		       uint32_t notify_mps)
{
	bool ok;
	(void)mps;
	if (!s_dev || ep_in > 255 || ep_out > 255 || ep_notify > 255 || notify_mps > NOTIFY_BUF)
		return -1;
	if (pipe == SHIM_PIPE_ADB)
		return alloc(T_IN_ADB, ADB_IN, (uint8_t)ep_in) && alloc(T_OUT_ADB, ADB_OUT, (uint8_t)ep_out) ? 0 : -1;
	ok = alloc(T_NOTIFY, NOTIFY_BUF, (uint8_t)ep_notify);
	for (int i = 0; ok && i < NIN; i++) {
		ok = alloc(T_IN0 + i, DATA_IN, (uint8_t)ep_in);
		// The allocator zeroed the buffer through the cache. Written back once here, it is never written by
		// this processor again, so the driver's write back before every use has nothing to do.
		if (ok && esp_cache_msync(s_t[T_IN0 + i]->data_buffer, s_t[T_IN0 + i]->data_buffer_size,
					  ESP_CACHE_MSYNC_FLAG_DIR_C2M | ESP_CACHE_MSYNC_FLAG_UNALIGNED) == ESP_OK)
			s_sync_skip[i] = (uintptr_t)s_t[T_IN0 + i]->data_buffer;
	}
	// The small ones first: shim_usb_bulk_out takes the first free transfer the data fits in.
	for (int i = 0; ok && i < NOUT; i++)
		ok = alloc(T_OUT0 + i, i < NOUT_SMALL ? OUT_SMALL_BUF : OUT_BUF, (uint8_t)ep_out);
	return ok ? 0 : -1;
}

int32_t shim_usb_control(uint32_t in_len, const uint8_t *buf, size_t len)
{
	if (len < 8 || in_len > CTRL_BUF - 8)
		return -1;
	return submit(T_CTRL, buf, len, (int)(8 + ((buf[0] & 0x80) ? in_len : len - 8)));
}

int32_t shim_usb_bulk_in(uint32_t pipe, uint32_t len)
{
	if (pipe == SHIM_PIPE_ADB)
		return len <= ADB_IN ? submit(T_IN_ADB, NULL, 0, (int)len) : -1;
	// Transfers on one endpoint complete in the order they were submitted, whichever of them is taken here.
	for (int i = T_IN0; pipe == SHIM_PIPE_DATA && len <= DATA_IN && i < T_OUT0; i++)
		if (s_t[i] && !s_busy[i])
			return submit(i, NULL, 0, (int)len);
	return -1;
}

int32_t shim_usb_bulk_out(uint32_t pipe, const uint8_t *data, size_t len)
{
	if (pipe == SHIM_PIPE_ADB)
		return submit(T_OUT_ADB, data, len, (int)len);
	for (int i = T_OUT0; i < T_COUNT; i++)
		if (s_t[i] && !s_busy[i] && len <= s_t[i]->data_buffer_size)
			return submit(i, data, len, (int)len);
	return -1;
}

int32_t shim_usb_interrupt_in(uint32_t len) { return len <= NOTIFY_BUF ? submit(T_NOTIFY, NULL, 0, (int)len) : -1; }

// Switching the port off while the library is still cleaning up after a device that vanished makes the library
// abort (its recovery then finds the port in the wrong state). So the port is only switched off when an enabled
// device sits on it, or when nothing has been open or vanished for a while and the library holds no device. When
// that is not so the request is refused (-1): the library recovers the port by itself once the device is closed, and
// the caller must not think the port is off, or it would ignore the device when it comes back.
#define PORT_QUIET_US 2000000
static bool s_port_off;

static bool port_off_allowed(void)
{
	usb_host_lib_info_t info;
	if (USB_DWC_HS.hprt_reg.val & (1u << 2))
		return true;
	return !s_dev && esp_timer_get_time() - s_quiet_since > PORT_QUIET_US && usb_host_lib_info(&info) == ESP_OK &&
	       info.num_devices == 0;
}

int32_t shim_usb_port_power(uint32_t on)
{
	if (on) {
		if (!s_port_off)
			return 0;
		if (usb_host_lib_set_root_port_power(true) != ESP_OK)
			return -1;
		s_port_off = false;
		return 0;
	}
	if (s_port_off)
		return 0;
	if (!port_off_allowed() || usb_host_lib_set_root_port_power(false) != ESP_OK)
		return -1;
	s_port_off = true;
	return 0;
}

uint32_t shim_usb_port_status(void)
{
	// Raw root port status: with no cable to the board this tells "nothing there" from "there but silent".
	uint32_t v = USB_DWC_HS.hprt_reg.val;
	return (v & 1) | ((v >> 2) & 1) << 1 | ((v >> 10) & 3) << 2;
}

#if LTEGW_ADB
extern const uint8_t key_start[] asm("_binary_phone_adb_key_pem_start");
extern const uint8_t key_end[] asm("_binary_phone_adb_key_pem_end");

int32_t shim_adb_sign(uint32_t unused, uint8_t *buf, size_t cap)
{
	uint8_t token[20];
	size_t n = 0;
	mbedtls_pk_context pk;
	(void)unused;
	if (cap < sizeof(token))
		return -1;
	memcpy(token, buf, sizeof(token));
	mbedtls_pk_init(&pk);
	psa_crypto_init();
	// adb signs the token as if it were a SHA-1 digest.
	int r = mbedtls_pk_parse_key(&pk, key_start, (size_t)(key_end - key_start), NULL, 0);
	if (r == 0)
		r = mbedtls_pk_sign(&pk, MBEDTLS_MD_SHA1, token, sizeof(token), buf, cap, &n);
	mbedtls_pk_free(&pk);
	return r == 0 ? (int32_t)n : -1;
}
#else
int32_t shim_adb_sign(uint32_t unused, uint8_t *buf, size_t cap)
{
	(void)unused;
	(void)buf;
	(void)cap;
	return -1;
}
#endif

// --- Cipher worker ---------------------------------------------------------------------------------------------------

// Below the USB library task (10) and the EMAC receive task (15) on core 0, above the idle task.
#define WORKER_PRIO 4
#define WORKER_MSG_MAX 4096
#define WORKER_DEPTH_MAX 8

void ltegw_rs_worker(void) __attribute__((noreturn));

// One direction of the hand-off between the gateway and the cipher worker: `n` slots of `slot` bytes, filled by one
// task and emptied by the other. `head` counts messages put and only the writer changes it; `tail` counts messages
// taken and only the reader does. Nothing is locked: FreeRTOS's message buffer took two critical sections and two
// copies for each message, four messages for each packet handed off.
struct ring {
	uint8_t *slots;
	uint16_t *len;
	uint32_t n, slot;
	uint32_t head, tail;
	// The reader is about to sleep, or sleeps, on `wake`.
	uint32_t waiting;
	SemaphoreHandle_t wake;
};

// Written once by shim_worker_start before the worker task exists, read-only afterwards.
static struct ring s_to_worker, s_from_worker;
static TaskHandle_t s_worker;
static size_t s_worker_max;

static void vcopy_task(int which, uint32_t stack_size);

static void worker(void *arg)
{
	(void)arg;
	vcopy_task(1, CONFIG_LTEGW_RUST_WORKER_STACK);
	ltegw_rs_worker();
}

static bool ring_make(struct ring *r, uint32_t msg_max, uint32_t depth)
{
	// Whole cache lines for each slot, in the main internal memory.
	r->slot = (msg_max + 63) & ~63u;
	r->n = depth;
	r->head = r->tail = r->waiting = 0;
	r->slots = heap_caps_aligned_alloc(64, (size_t)depth * r->slot, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
	r->len = calloc(depth, sizeof(*r->len));
	r->wake = xSemaphoreCreateBinary();
	return r->slots && r->len && r->wake;
}

static void ring_drop(struct ring *r)
{
	free(r->slots);
	free(r->len);
	if (r->wake)
		vSemaphoreDelete(r->wake);
	memset(r, 0, sizeof(*r));
}

int32_t shim_worker_start(uint32_t msg_max, uint32_t depth)
{
	if (s_worker)
		return 0;
	if (msg_max == 0 || msg_max > WORKER_MSG_MAX || depth == 0 || depth > WORKER_DEPTH_MAX)
		return -1;
	s_worker_max = msg_max;
	if (ring_make(&s_to_worker, msg_max, depth) && ring_make(&s_from_worker, msg_max, depth) &&
	    xTaskCreatePinnedToCore(worker, "cipher", CONFIG_LTEGW_RUST_WORKER_STACK, NULL, WORKER_PRIO, &s_worker,
				    0) == pdPASS)
		return 0;
	ring_drop(&s_to_worker);
	ring_drop(&s_from_worker);
	s_worker = NULL;
	return -1;
}

static TickType_t ticks(uint32_t ms) { return ms == UINT32_MAX ? portMAX_DELAY : pdMS_TO_TICKS(ms); }

// Puts one message. A full ring is waited on a tick at a time: it means the reader is `n` messages behind, which
// the gateway never lets happen to the worker and the worker meets only after the gateway gave up on a job.
static int32_t ring_put(struct ring *r, const uint8_t *msg, size_t len, uint32_t wait_ms)
{
	if (!r->slots || len == 0 || len > s_worker_max)
		return -1;
	uint32_t h = r->head;
	TickType_t left = ticks(wait_ms);
	while (h - __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE) >= r->n) {
		if (!left)
			return -1;
		vTaskDelay(1);
		if (left != portMAX_DELAY)
			left--;
	}
	uint32_t i = h % r->n;
	memcpy(r->slots + (size_t)i * r->slot, msg, len);
	r->len[i] = (uint16_t)len;
	// The writer publishes and then looks whether the reader sleeps; the reader says it will sleep and then looks
	// for a message. With both steps in one total order, one of the two always sees the other.
	__atomic_store_n(&r->head, h + 1, __ATOMIC_SEQ_CST);
	if (__atomic_load_n(&r->waiting, __ATOMIC_SEQ_CST))
		xSemaphoreGive(r->wake);
	return 0;
}

// Takes one message: its length, 0 when none came within the wait. A message longer than cap would stay at the head
// for good, so a smaller buffer is refused outright.
static int32_t ring_get(struct ring *r, uint8_t *out, size_t cap, uint32_t wait_ms)
{
	if (!r->slots || cap < s_worker_max)
		return -1;
	uint32_t t = r->tail;
	if (t == __atomic_load_n(&r->head, __ATOMIC_ACQUIRE)) {
		TickType_t wait = ticks(wait_ms);
		if (!wait)
			return 0;
		__atomic_store_n(&r->waiting, 1, __ATOMIC_SEQ_CST);
		bool got;
		// A wake left over from an earlier message ends one sleep early; the loop sleeps again.
		while (!(got = t != __atomic_load_n(&r->head, __ATOMIC_SEQ_CST)) && xSemaphoreTake(r->wake, wait) == pdTRUE)
			;
		__atomic_store_n(&r->waiting, 0, __ATOMIC_SEQ_CST);
		if (!got && t == __atomic_load_n(&r->head, __ATOMIC_SEQ_CST))
			return 0;
	}
	uint32_t i = t % r->n;
	size_t len = r->len[i];
	memcpy(out, r->slots + (size_t)i * r->slot, len);
	__atomic_store_n(&r->tail, t + 1, __ATOMIC_RELEASE);
	return (int32_t)len;
}

int32_t shim_worker_send(uint32_t unused, const uint8_t *msg, size_t len)
{
	(void)unused;
	return ring_put(&s_to_worker, msg, len, 0);
}

int32_t shim_worker_recv(uint32_t wait_ms, uint8_t *out, size_t cap)
{
	return ring_get(&s_from_worker, out, cap, wait_ms);
}

int32_t shim_worker_take(uint32_t wait_ms, uint8_t *out, size_t cap)
{
	return ring_get(&s_to_worker, out, cap, wait_ms);
}

int32_t shim_worker_give(uint32_t wait_ms, const uint8_t *msg, size_t len)
{
	return ring_put(&s_from_worker, msg, len, wait_ms);
}

uint32_t shim_worker_stack_free(void) { return s_worker ? (uint32_t)uxTaskGetStackHighWaterMark(s_worker) : 0; }

// Written by the worker, read by the gateway; one aligned word, so a reader sees an old or a new value, never a mix.
static volatile uint32_t s_worker_note;

void shim_worker_note(uint32_t word) { s_worker_note = word; }

uint32_t shim_worker_noted(void) { return s_worker_note; }

int32_t shim_worker_log(uint32_t level, const uint8_t *line, size_t len)
{
	(void)level;
	portENTER_CRITICAL(&s_log_mux);
	keep_put(line, len);
	for (size_t i = 0; i < len && s_pend_len < PEND_SIZE; i++)
		s_pend[(s_pend_head + s_pend_len++) % PEND_SIZE] = (char)line[i];
	portEXIT_CRITICAL(&s_log_mux);
	return 0;
}

// --- Last words -----------------------------------------------------------------------------------------------------
// When C code gives up (assert, ESP_ERROR_CHECK, abort) it says where in the log that survives the restart. Nobody
// can read the serial port. No formatted printing here: this can run in an interrupt.

static void note(const char *s)
{
	if (s)
		keep_put((const uint8_t *)s, strnlen(s, 120));
}

static void note_num(uint32_t v, unsigned base)
{
	char b[12];
	int i = sizeof(b);
	do {
		unsigned d = v % base;
		b[--i] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
		v /= base;
	} while (v && i > 0);
	keep_put((const uint8_t *)b + i, sizeof(b) - (size_t)i);
}

void __real_abort(void) __attribute__((noreturn));
void __wrap_abort(void)
{
	note("E (0) shim: abort() called from 0x");
	note_num((uint32_t)(uintptr_t)__builtin_return_address(0), 16);
	note("\n");
	__real_abort();
}

void __real___assert_func(const char *file, int line, const char *func, const char *expr) __attribute__((noreturn));
void __wrap___assert_func(const char *file, int line, const char *func, const char *expr)
{
	note("E (0) shim: assert failed: ");
	note(file);
	note(":");
	note_num((uint32_t)line, 10);
	note(" ");
	note(func);
	note(" (");
	note(expr);
	note(")\n");
	__real___assert_func(file, line, func, expr);
}

// A processor exception or a watchdog reaches none of the three above: ESP-IDF's panic handler prints to the serial
// port and restarts. Its reason, the instruction and the return address go into the surviving log first.
void __real_esp_panic_handler(panic_info_t *info);
void __wrap_esp_panic_handler(panic_info_t *info)
{
	const RvExcFrame *f = info ? info->frame : NULL;
	note("E (0) shim: panic on core ");
	note_num(info ? (uint32_t)info->core : 9, 10);
	note(": ");
	note(info && info->reason ? info->reason : "?");
	note(" (");
	note(info && info->description ? info->description : "?");
	note(") at 0x");
	note_num(info ? (uint32_t)(uintptr_t)info->addr : 0, 16);
	if (f) {
		note(", return address 0x");
		note_num((uint32_t)f->ra, 16);
		note(", cause 0x");
		note_num((uint32_t)f->mcause, 16);
		note(", value 0x");
		note_num((uint32_t)f->mtval, 16);
		note(", stack 0x");
		note_num((uint32_t)f->sp, 16);
	}
	note("\n");
	__real_esp_panic_handler(info);
}

void __real__esp_error_check_failed(esp_err_t rc, const char *file, int line, const char *function, const char *expression)
	__attribute__((noreturn));
void __wrap__esp_error_check_failed(esp_err_t rc, const char *file, int line, const char *function, const char *expression)
{
	note("E (0) shim: error check failed: 0x");
	note_num((uint32_t)rc, 16);
	note(" ");
	note(file);
	note(":");
	note_num((uint32_t)line, 10);
	note(" ");
	note(function);
	note(" (");
	note(expression);
	note(")\n");
	__real__esp_error_check_failed(rc, file, line, function, expression);
}

// --- Copying -------------------------------------------------------------------------------------------------------
// Copying packets between buffers was the gateway core's largest single cost. The vector unit copies sixteen bytes
// in three instructions (copy_pie.S), but only a task that owns a vector context may use it: never an interrupt, and
// not a task with a small stack, because the first use puts the context's save area on the task's stack. So memcpy
// is wrapped, and a large copy goes to the vector unit when the caller's stack is the gateway task's or the cipher
// worker's. Both use the vector unit for ChaCha20 anyway. Everything else, and the ends of a copy that do not fill
// an aligned block, goes to the C library as before.

uint32_t ltegw_copy16(void *dst, const void *src, uint32_t n);
void *__real_memcpy(void *dst, const void *src, size_t n);

#define VCOPY_MIN 256
#define VCOPY_ON 0x76635079u
// Not zero, so these are loaded with the image and hold their values before the startup code clears memory.
static volatile uint32_t s_vcopy = 1;
static volatile uintptr_t s_vstack_lo[2] = { 1, 1 }, s_vstack_len[2] = { 0, 0 };

#if LTEGW_PROF
// Who copies and who fills, on the gateway's core: calls and bytes by return address. The profile prints it.
struct ltegw_caller ltegw_callers[2][LTEGW_CALLERS];
static inline void __attribute__((always_inline)) caller_note(int kind, uintptr_t ra, size_t n)
{
	if (rv_utils_get_core_id() != 1 || rv_utils_get_cycle_count() == 0)
		return;
	struct ltegw_caller *t = ltegw_callers[kind];
	for (unsigned i = (ra >> 1) % LTEGW_CALLERS, k = 0; k < 8; k++, i = (i + 1) % LTEGW_CALLERS) {
		if (t[i].ra == ra || t[i].ra == 0) {
			t[i].ra = ra;
			t[i].calls++;
			t[i].bytes += n;
			return;
		}
	}
}
#else
#define caller_note(kind, ra, n) ((void)0)
#endif

void *IRAM_ATTR __wrap_memcpy(void *dst, const void *src, size_t n)
{
	caller_note(0, (uintptr_t)__builtin_return_address(0), n);
	// Only between places in the main internal memory: that is where packets are, and nothing here has been
	// tried on the slow regions or on memory behind another bus.
	const uintptr_t span = SOC_DRAM_HIGH - SOC_DRAM_LOW;
	if (n >= VCOPY_MIN && n < span && s_vcopy == VCOPY_ON && (uintptr_t)dst - SOC_DRAM_LOW < span - n &&
	    (uintptr_t)src - SOC_DRAM_LOW < span - n) {
		uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
		if (sp - s_vstack_lo[0] < s_vstack_len[0] || sp - s_vstack_lo[1] < s_vstack_len[1]) {
			// The start, up to where dst is aligned; whole blocks, short of the end by what the vector loop
			// reads ahead; then the rest.
			size_t head = (0 - (uintptr_t)dst) & 15;
			if (head)
				__real_memcpy(dst, src, head);
			size_t done = head + 16 * ltegw_copy16((uint8_t *)dst + head, (const uint8_t *)src + head, (n - head - 16) / 16);
			__real_memcpy((uint8_t *)dst + done, (const uint8_t *)src + done, n - done);
			return dst;
		}
	}
	return __real_memcpy(dst, src, n);
}

// FreeRTOS's critical section, which every queue, buffer, lock and driver call on the packet path takes: about
// forty for a packet each way. On this chip revision the interrupt threshold is a memory-mapped register, each
// change of it is a read, a write and a read back with interrupts off, and the port and the spinlock inside it each
// raise and restore it: six changes and about 300 cycles for one enter and exit. These do the same thing with two:
// raise the threshold once, take the lock, and put the old threshold back at the outermost exit. The state is the
// port's own (the nesting count, the saved threshold, the lock's owner and count), so the port's other entry
// points, which the linker does not redirect, mix with these freely.
extern volatile UBaseType_t port_uxCriticalNesting[portNUM_PROCESSORS];
extern volatile UBaseType_t port_uxOldInterruptState[portNUM_PROCESSORS];
extern volatile UBaseType_t port_uxInterruptNesting[portNUM_PROCESSORS];
#if LTEGW_PROF
uint32_t ltegw_crit[2];
#endif

// Takes a free lock for this core: true when it did. ESP-IDF's own helper names its labels, so it fits a function
// only once.
static inline bool __attribute__((always_inline)) lock_take(volatile uint32_t *owner, uint32_t me)
{
	uint32_t seen, failed = 0;
	__asm__ __volatile__("1: lr.w %0, 0(%2)\n"
			     "bne %0, %3, 2f\n"
			     "sc.w %1, %4, 0(%2)\n"
			     "bnez %1, 1b\n"
			     "2:\n"
			     : "=&r"(seen), "+r"(failed)
			     : "r"(owner), "r"(SPINLOCK_FREE), "r"(me)
			     : "memory");
	return seen == SPINLOCK_FREE;
}

BaseType_t IRAM_ATTR __wrap_xPortEnterCriticalTimeout(portMUX_TYPE *mux, BaseType_t timeout)
{
	uint32_t ms = RV_CLEAR_CSR(mstatus, MSTATUS_MIE);
	uint32_t old = REG_READ(CLIC_INT_THRESH_REG);
	if (old != RVHAL_EXCM_LEVEL_CLIC) {
		REG_WRITE(CLIC_INT_THRESH_REG, RVHAL_EXCM_LEVEL_CLIC);
		REG_READ(CLIC_INT_THRESH_REG);
	}
	RV_SET_CSR(mstatus, ms & MSTATUS_MIE);
	uint32_t core = rv_utils_get_core_id();
	uint32_t me = core == 0 ? SPINLOCK_OWNER_ID_0 : SPINLOCK_OWNER_ID_1;
	if (mux->owner != me && !lock_take(&mux->owner, me)) {
		// The other core holds it. Wait as the port does: not at all, for a number of cycles, or for ever.
		uint32_t t0 = rv_utils_get_cycle_count();
		for (;;) {
			if (timeout == SPINLOCK_NO_WAIT ||
			    (timeout != SPINLOCK_WAIT_FOREVER && rv_utils_get_cycle_count() - t0 > (uint32_t)timeout)) {
				if (old != RVHAL_EXCM_LEVEL_CLIC) {
					REG_WRITE(CLIC_INT_THRESH_REG, old);
					REG_READ(CLIC_INT_THRESH_REG);
				}
				return pdFAIL;
			}
			if (lock_take(&mux->owner, me))
				break;
		}
	}
	mux->count++;
	UBaseType_t n = port_uxCriticalNesting[core] + 1;
	port_uxCriticalNesting[core] = n;
	if (n == 1)
		port_uxOldInterruptState[core] = old;
#if LTEGW_PROF
	ltegw_crit[core & 1]++;
#endif
	return pdPASS;
}

void IRAM_ATTR __wrap_vPortExitCriticalMultiCore(portMUX_TYPE *mux)
{
	if (--mux->count == 0)
		mux->owner = SPINLOCK_FREE;
	uint32_t core = rv_utils_get_core_id();
	UBaseType_t n = port_uxCriticalNesting[core];
	if (n > 0) {
		port_uxCriticalNesting[core] = --n;
		if (n == 0) {
			// The read back is not optional: without it the board hung in early boot, one core never taking
			// another interrupt.
			uint32_t old = port_uxOldInterruptState[core];
			if (old != RVHAL_EXCM_LEVEL_CLIC) {
				REG_WRITE(CLIC_INT_THRESH_REG, old);
				REG_READ(CLIC_INT_THRESH_REG);
			}
		}
	}
}

// Whether this core is in an interrupt handler. The port raises the threshold to read its core's count without
// being moved to the other core in between; turning interrupts off for the two instructions does the same.
BaseType_t IRAM_ATTR __wrap_xPortInIsrContext(void)
{
	uint32_t ms = RV_CLEAR_CSR(mstatus, MSTATUS_MIE);
	BaseType_t r = port_uxInterruptNesting[rv_utils_get_core_id()];
	RV_SET_CSR(mstatus, ms & MSTATUS_MIE);
	return r;
}

// Zeroing is the same story on a smaller scale: the cipher zeroes and wipes its keystream buffer and its table of
// key multiples for every packet, about 2.8 KB, and the C library's memset is a loop in the ROM. The same guard:
// only the two tasks, only the main internal memory. Without the memory test a zero fill of a block in one of the
// slow regions panicked the board.
uint32_t ltegw_zero16(void *dst, uint32_t n);
void *__real_memset(void *dst, int c, size_t n);
void *IRAM_ATTR __wrap_memset(void *dst, int c, size_t n)
{
	caller_note(1, (uintptr_t)__builtin_return_address(0), n);
	const uintptr_t span = SOC_DRAM_HIGH - SOC_DRAM_LOW;
	if (n >= 128 && n < span && c == 0 && s_vcopy == VCOPY_ON && (uintptr_t)dst - SOC_DRAM_LOW < span - n) {
		uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
		if (sp - s_vstack_lo[0] < s_vstack_len[0] || sp - s_vstack_lo[1] < s_vstack_len[1]) {
			size_t head = (0 - (uintptr_t)dst) & 15;
			if (head)
				__real_memset(dst, 0, head);
			size_t done = head + 16 * ltegw_zero16((uint8_t *)dst + head, (n - head) / 16);
			if (done < n)
				__real_memset((uint8_t *)dst + done, 0, n - done);
			return dst;
		}
	}
	return __real_memset(dst, c, n);
}

// The calling task may copy on the vector unit from now on.
static void vcopy_task(int which, uint32_t stack_size)
{
	s_vstack_lo[which] = (uintptr_t)pxTaskGetStackStart(NULL);
	s_vstack_len[which] = stack_size;
}

// Checked once against the C library, in the gateway task, before anything may use it: every alignment of both
// ends, lengths around the block size, and the bytes on either side of the destination.
static void vcopy_check(void)
{
	enum { ROOM = 2048 + 64 };
	static const uint16_t lens[] = { 256, 257, 271, 272, 273, 287, 288, 511, 1024, 1408, 1514, 2000 };
	// Internal memory a driver could use: the vector unit is used for nothing else.
	uint8_t *src = heap_caps_malloc(ROOM, MALLOC_CAP_DMA), *dst = heap_caps_malloc(ROOM, MALLOC_CAP_DMA),
		*want = heap_caps_malloc(ROOM, MALLOC_CAP_DMA);
	// Through pointers the compiler cannot see through, so that the calls below are really made.
	void *(*volatile lib)(void *, const void *, size_t) = __real_memcpy;
	void *(*volatile wrapped)(void *, const void *, size_t) = memcpy;
	void *(*volatile fill)(void *, int, size_t) = memset;
	uint32_t bad = 0, t_lib = 0, t_vec = 0, c;
	if (src && dst && want) {
		for (int i = 0; i < ROOM; i++)
			src[i] = (uint8_t)(i * 131 + (i >> 8) + 7);
		vcopy_task(0, CONFIG_LTEGW_RUST_GATEWAY_STACK);
		s_vcopy = VCOPY_ON;
		for (unsigned l = 0; l < sizeof(lens) / sizeof(lens[0]); l++)
			for (unsigned d = 0; d < 17; d++)
				for (unsigned so = 0; so < 17; so++) {
					memset(dst, 0xa5, ROOM);
					memset(want, 0xa5, ROOM);
					lib(want + 16 + d, src + so, lens[l]);
					wrapped(dst + 16 + d, src + so, lens[l]);
					bad += memcmp(dst, want, ROOM) != 0;
					// And the zero fill, over part of the same stretch.
					__real_memset(want + 16 + d, 0, lens[l] / (1 + so % 2));
					fill(dst + 16 + d, 0, lens[l] / (1 + so % 2));
					bad += memcmp(dst, want, ROOM) != 0;
				}
		for (int i = 0; i < 64; i++) {
			c = esp_cpu_get_cycle_count();
			lib(dst + 2, src + 1, 1408);
			t_lib += esp_cpu_get_cycle_count() - c;
			c = esp_cpu_get_cycle_count();
			wrapped(dst + 2, src + 1, 1408);
			t_vec += esp_cpu_get_cycle_count() - c;
		}
		// Built for a chip revision the loop was not checked on it copies nothing, and the wrapper still copies
		// everything through the C library: correct, and no faster.
		if (bad)
			s_vcopy = 1;
		ESP_LOGI("shim", "vector copy and fill %s (%u of %u runs differ from the C library); 1408 bytes copied in %u "
			 "cycles, memcpy %u", bad ? "NOT used" : "in use", (unsigned)bad, 2 * 12 * 17 * 17, (unsigned)t_vec / 64,
			 (unsigned)t_lib / 64);
	} else {
		vcopy_task(0, CONFIG_LTEGW_RUST_GATEWAY_STACK);
	}
	free(src);
	free(dst);
	free(want);
}

// --- Start ---------------------------------------------------------------------------------------------------------

static void gateway(void *arg)
{
	(void)arg;
	ltegw_rs_main();
}

void app_main(void)
{
	// The radio stays in reset: this pin is the C6's enable, and nothing ever raises it.
	gpio_config_t c6 = { .pin_bit_mask = 1ULL << C6_EN_GPIO, .mode = GPIO_MODE_OUTPUT };
	gpio_set_level(C6_EN_GPIO, 0);
	gpio_config(&c6);
	gpio_set_level(C6_EN_GPIO, 0);

	// The gateway's whole state lives on its stack. The main task's stack is allocated before the startup memory
	// joins the heap and could never be this large, so the gateway gets a task of its own, made from here.
	cache_counts_start();
#if LTEGW_PROF
	profile_start();
#endif
	if (xTaskCreatePinnedToCore(gateway, "gateway", CONFIG_LTEGW_RUST_GATEWAY_STACK, NULL, 5, NULL, 1) == pdPASS)
		return;
	// Left in the RTC copy, so the next boot can still show why.
	char line[128];
	int n = snprintf(line, sizeof(line), "E shim: no memory for the gateway's %d byte stack, largest free block %u\n",
			 CONFIG_LTEGW_RUST_GATEWAY_STACK, (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT));
	if (s_keep.magic != KEEP_MAGIC || s_keep.head >= KEEP_SIZE || s_keep.len > KEEP_SIZE) {
		s_keep.magic = KEEP_MAGIC;
		s_keep.head = s_keep.len = 0;
	}
	if (n > 0)
		keep_put((const uint8_t *)line, (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1);
	fputs(line, stdout);
	abort();
}
