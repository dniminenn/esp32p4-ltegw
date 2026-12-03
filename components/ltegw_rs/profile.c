// Where the processor time goes, for `make build PROF=1`. See profile.h.
//
// Needs FreeRTOS run time statistics, which the normal configuration leaves off: set
// CONFIG_FREERTOS_USE_TRACE_FACILITY=y and CONFIG_FREERTOS_GENERATE_RUN_TIME_STATS=y in sdkconfig for the measuring
// build. Without them this file is empty. Two things then appear in the log:
//   cpu: once a second while a core is busy, each task's share of one core in percent.
//   pf:  when a busy stretch ends, the code addresses a timer interrupt found each core at, most frequent first, as
//        address:count. tools/profile-names.py turns them into function names with the build's ELF file.
#include "sdkconfig.h"
#include "profile.h"
#include "shim.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#if configGENERATE_RUN_TIME_STATS && configUSE_TRACE_FACILITY
#include <stdio.h>
#include <string.h>
#include "driver/gptimer.h"
#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "riscv/rv_utils.h"
#include "soc/cache_struct.h"

// Critical sections entered, by core, counted by the shim's own version of them.
extern uint32_t ltegw_crit[2];
#define s_crit ltegw_crit
static uint32_t s_crit0[2], s_crit_pair;

// The caches' counters are the shim's (shim_cache_count); this keeps where they stood when a busy stretch began.
static uint64_t s_cc0[12];

// Set to 1 to measure, once at start, what a cache miss costs. It puts 20 KB of code in internal memory.
#ifndef LTEGW_CACHE_COST
#define LTEGW_CACHE_COST 0
#endif
#if LTEGW_CACHE_COST
// What a cache miss costs. 5,120 instructions in a straight line are 20 KB, more than the 16 KB instruction cache,
// so every pass misses all 320 lines; the same instructions in an eight-instruction loop miss none. Once in
// internal memory and once in flash. For data: one word from each of 2,048 lines over 128 KB, twice the data cache,
// against the same number of reads within 4 KB. Measured on revision 1.3: a missed instruction line costs 12 cycles
// from internal memory and from flash alike, a missed data line 6 and 8, and the miss counters count about one per
// cycle waited, not one per line. The caches' next-line prefetch (autoload) made the straight line slower in both
// of its trigger modes, so it stays off.
__asm__(".pushsection .iram1.pf_run_ram,\"ax\",@progbits\n"
	".option push\n.option norvc\n.balign 64\n.global pf_run_ram\n.type pf_run_ram,@function\n"
	"pf_run_ram:\n.rept 5120\naddi a0,a0,1\n.endr\nret\n"
	".balign 64\n.global pf_run_loop\n.type pf_run_loop,@function\n"
	"pf_run_loop:\nli a1,640\n1:\n.rept 8\naddi a0,a0,1\n.endr\naddi a1,a1,-1\nbnez a1,1b\nret\n"
	".option pop\n.popsection\n"
	".pushsection .text.pf_run_flash,\"ax\",@progbits\n"
	".option push\n.option norvc\n.balign 4\n.global pf_run_flash\n.type pf_run_flash,@function\n"
	"pf_run_flash:\n.rept 5120\naddi a0,a0,1\n.endr\nret\n"
	".option pop\n.popsection\n");
uint32_t pf_run_ram(uint32_t), pf_run_loop(uint32_t), pf_run_flash(uint32_t);

static char s_cost[700];
static int s_cost_n;

static void cache_cost_run(const char *what, uint32_t (*volatile f)(uint32_t))
{
	uint32_t best = UINT32_MAX, hit = 0, miss = 0, x = 0;
	for (int i = 0; i < 8; i++) {
		CACHE.l1_cache_acs_cnt_ctrl.val = (0x33u << 16) | 0x33;
		uint32_t t0 = rv_utils_get_cycle_count();
		x = f(x);
		uint32_t t = rv_utils_get_cycle_count() - t0;
		uint32_t h = CACHE.l1_ibus0_acs_hit_cnt.val + CACHE.l1_ibus1_acs_hit_cnt.val;
		uint32_t m = CACHE.l1_ibus0_acs_miss_cnt.val + CACHE.l1_ibus1_acs_miss_cnt.val;
		if (t < best) {
			best = t;
			hit = h;
			miss = m;
		}
	}
	s_cost_n += snprintf(s_cost + s_cost_n, sizeof(s_cost) - s_cost_n, "%s: 5120 instr %u cyc, hit %u miss %u; ", what,
			     (unsigned)best, (unsigned)hit, (unsigned)miss);
}

static void cache_cost_data(const char *what, const volatile uint8_t *base, uint32_t span)
{
	uint32_t best = UINT32_MAX, hit = 0, miss = 0, x = 0;
	for (int i = 0; i < 8; i++) {
		CACHE.l1_cache_acs_cnt_ctrl.val = (0x33u << 16) | 0x33;
		uint32_t t0 = rv_utils_get_cycle_count();
		for (uint32_t k = 0, o = 0; k < 2048; k++, o = (o + 64) & (span - 1))
			x += base[o];
		uint32_t t = rv_utils_get_cycle_count() - t0;
		uint32_t h = CACHE.l1_dbus0_acs_hit_cnt.val + CACHE.l1_dbus1_acs_hit_cnt.val;
		uint32_t m = CACHE.l1_dbus0_acs_miss_cnt.val + CACHE.l1_dbus1_acs_miss_cnt.val;
		if (t < best) {
			best = t;
			hit = h;
			miss = m;
		}
	}
	s_cost_n += snprintf(s_cost + s_cost_n, sizeof(s_cost) - s_cost_n, "%s: 2048 reads %u cyc, hit %u miss %u; ", what,
			     (unsigned)best, (unsigned)hit, (unsigned)miss + 0 * (unsigned)x);
}

static void cache_cost(void)
{
	extern const uint8_t _data_start[], _rodata_start[];
	cache_cost_run("ram loop", pf_run_loop);
	cache_cost_run("ram line", pf_run_ram);
	cache_cost_run("flash line", pf_run_flash);
	cache_cost_data("ram 4K", _data_start, 4096);
	cache_cost_data("ram 128K", _data_start, 131072);
	cache_cost_data("flash 4K", _rodata_start, 4096);
	cache_cost_data("flash 128K", _rodata_start, 131072);
}
#else
static char s_cost[1];
static int s_cost_n;
static void cache_cost(void) {}
#endif

static void cache_counts_start(void)
{
	for (int i = 0; i < 12; i++)
		s_cc0[i] = shim_cache_count(i);
	memset(ltegw_callers, 0, sizeof(ltegw_callers));
	s_crit0[0] = s_crit[0];
	s_crit0[1] = s_crit[1];
	if (!s_crit_pair) {
		static portMUX_TYPE m = portMUX_INITIALIZER_UNLOCKED;
		uint32_t t0 = rv_utils_get_cycle_count();
		for (int i = 0; i < 64; i++) {
			portENTER_CRITICAL(&m);
			portEXIT_CRITICAL(&m);
		}
		s_crit_pair = (rv_utils_get_cycle_count() - t0) / 64;
	}
}

static void cache_counts_print(void)
{
	uint32_t c[8];
	for (int i = 0; i < 8; i++)
		c[i] = (uint32_t)((shim_cache_count(i) - s_cc0[i]) / 1000);
	ESP_LOGI("cache", "thousands. L1 fetch: core 0 %u hits %u misses, core 1 %u hits %u misses", (unsigned)c[0],
		 (unsigned)c[1], (unsigned)c[2], (unsigned)c[3]);
	ESP_LOGI("cache", "thousands. L1 data: core 0 %u hits %u misses, core 1 %u hits %u misses", (unsigned)c[4],
		 (unsigned)c[5], (unsigned)c[6], (unsigned)c[7]);
	for (int kind = 0; kind < 2; kind++) {
		static char line[200];
		int o = 0, k = 0;
		for (int i = 0; i < LTEGW_CALLERS; i++) {
			struct ltegw_caller *c = &ltegw_callers[kind][i];
			if (c->calls < 2000)
				continue;
			o += snprintf(line + o, sizeof(line) - (size_t)o, " %x:%u:%u", (unsigned)c->ra, (unsigned)c->calls,
				      (unsigned)c->bytes);
			if (++k % 5 == 0) {
				ESP_LOGI("who", "%s%s", kind ? "fill" : "copy", line);
				o = 0;
				if (k % 20 == 0)
					vTaskDelay(pdMS_TO_TICKS(250));
			}
		}
		if (o)
			ESP_LOGI("who", "%s%s", kind ? "fill" : "copy", line);
		vTaskDelay(pdMS_TO_TICKS(250));
	}
	for (int o = 0; o < s_cost_n; o += 180)
		ESP_LOGI("cache", "cost: %.180s", s_cost + o);
	ESP_LOGI("cache", "critical sections: core 0 %u, core 1 %u; one enter and exit %u cycles",
		 (unsigned)(s_crit[0] - s_crit0[0]), (unsigned)(s_crit[1] - s_crit0[1]), (unsigned)s_crit_pair);
	ESP_LOGI("cache", "L2 misses: fetch %u %u, data %u %u", (unsigned)(shim_cache_count(8) - s_cc0[8]), (unsigned)(shim_cache_count(9) - s_cc0[9]),
		 (unsigned)(shim_cache_count(10) - s_cc0[10]), (unsigned)(shim_cache_count(11) - s_cc0[11]));
}

void vPortExitCriticalMultiCore(portMUX_TYPE *mux);

// A sampling profile: a timer interrupt on each core counts where the interrupted code was, in buckets of 256 bytes
// of code (128 in internal memory). Printed and cleared when a busy stretch ends.
#define PF_FLASH0 0x40000000u
#define PF_FLASH_N (0x90000 / 128)
#define PF_IRAM0 0x4ff00000u
#define PF_IRAM_N (0x11000 / 128)
#define PF_ROM0 0x4fc00000u
#define PF_ROM_N (0x20000 / 256)
#define PF_N (PF_FLASH_N + PF_IRAM_N + PF_ROM_N + 1)
static uint16_t s_pf[2][PF_N];
static volatile uint32_t s_pf_total[2];
// Pause both samplers before clearing or printing: a dump must describe a fixed interval.
static uint32_t s_pf_enabled, s_pf_writing[2];

static void pf_pause(void)
{
	__atomic_store_n(&s_pf_enabled, 0, __ATOMIC_SEQ_CST);
	while (__atomic_load_n(&s_pf_writing[0], __ATOMIC_SEQ_CST) ||
	       __atomic_load_n(&s_pf_writing[1], __ATOMIC_SEQ_CST))
		;
}

static bool IRAM_ATTR pf_tick(gptimer_handle_t t, const gptimer_alarm_event_data_t *e, void *ctx)
{
	unsigned core = (unsigned)(uintptr_t)ctx;
	__atomic_store_n(&s_pf_writing[core], 1, __ATOMIC_SEQ_CST);
	if (!__atomic_load_n(&s_pf_enabled, __ATOMIC_SEQ_CST)) {
		__atomic_store_n(&s_pf_writing[core], 0, __ATOMIC_SEQ_CST);
		return false;
	}
	uint32_t pc = RV_READ_CSR(mepc), i;
	(void)t;
	(void)e;
	// Code that ran with interrupts masked is found where the mask is lifted. There the interrupted task's return
	// address says who had masked them, which is the more useful place to count. It is the second word of the
	// frame the interrupt entry saved on the task's stack, and the task's control block starts with that pointer.
	if (pc - (uint32_t)vPortExitCriticalMultiCore < 0x90) {
		const uint32_t *const *tcb = (const uint32_t *const *)xTaskGetCurrentTaskHandleForCore(core);
		if (tcb && *tcb)
			pc = (*tcb)[1];
	}
	if (pc - PF_FLASH0 < PF_FLASH_N * 128u)
		i = (pc - PF_FLASH0) / 128;
	else if (pc - PF_IRAM0 < PF_IRAM_N * 128u)
		i = PF_FLASH_N + (pc - PF_IRAM0) / 128;
	else if (pc - PF_ROM0 < PF_ROM_N * 256u)
		i = PF_FLASH_N + PF_IRAM_N + (pc - PF_ROM0) / 256;
	else
		i = PF_N - 1;
	if (s_pf[core][i] != UINT16_MAX)
		s_pf[core][i]++;
	s_pf_total[core]++;
	__atomic_store_n(&s_pf_writing[core], 0, __ATOMIC_SEQ_CST);
	return false;
}

static void pf_start(void *arg)
{
	unsigned core = (unsigned)(uintptr_t)arg;
	gptimer_handle_t t = NULL;
	gptimer_config_t c = { .clk_src = GPTIMER_CLK_SRC_DEFAULT, .direction = GPTIMER_COUNT_UP, .resolution_hz = 1000000,
			       .intr_priority = 3 };
	// Different periods, neither a multiple of the millisecond tick.
	gptimer_alarm_config_t a = { .alarm_count = core ? 211 : 199, .reload_count = 0, .flags.auto_reload_on_alarm = true };
	gptimer_event_callbacks_t cb = { .on_alarm = pf_tick };
	if (gptimer_new_timer(&c, &t) == ESP_OK && gptimer_register_event_callbacks(t, &cb, arg) == ESP_OK &&
	    gptimer_set_alarm_action(t, &a) == ESP_OK && gptimer_enable(t) == ESP_OK)
		gptimer_start(t);
	vTaskDelete(NULL);
}

static void pf_clear(void)
{
	memset(s_pf, 0, sizeof(s_pf));
	s_pf_total[0] = s_pf_total[1] = 0;
}

// Every place with at least two samples, in address order, a few lines at a time so that a reader polling the log
// keeps up with it.
static void pf_dump(void)
{
	static char line[200];
	for (int c = 0; c < 2; c++) {
		int o = snprintf(line, sizeof(line), "c%d n=%u", c, (unsigned)s_pf_total[c]), k = 0, lines = 0;
		for (int i = 0; i < PF_N; i++) {
			if (s_pf[c][i] < 2)
				continue;
			uint32_t addr = i < PF_FLASH_N ? PF_FLASH0 + (uint32_t)i * 128 :
					i < PF_FLASH_N + PF_IRAM_N ? PF_IRAM0 + (uint32_t)(i - PF_FLASH_N) * 128 :
					i < PF_N - 1 ? PF_ROM0 + (uint32_t)(i - PF_FLASH_N - PF_IRAM_N) * 256 : 0;
			o += snprintf(line + o, sizeof(line) - (size_t)o, " %x:%u", (unsigned)addr, s_pf[c][i]);
			if (++k % 10 == 0) {
				ESP_LOGI("pf", "%s", line);
				o = snprintf(line, sizeof(line), "c%d", c);
				if (++lines % 4 == 0)
					vTaskDelay(pdMS_TO_TICKS(250));
			}
		}
		if (o > 3)
			ESP_LOGI("pf", "%s", line);
		vTaskDelay(pdMS_TO_TICKS(250));
	}
	pf_clear();
}

#define CPUSTAT_TASKS 32
// Once a second, while a core is more than a quarter busy: each task's share of one core in percent. Time spent in
// an interrupt counts for the task it interrupted.
static void cpustat(void *arg)
{
	static TaskStatus_t st[CPUSTAT_TASKS];
	static struct {
		TaskHandle_t h;
		configRUN_TIME_COUNTER_TYPE rt;
	} prev[CPUSTAT_TASKS];
	static char line[240];
	int64_t t0 = esp_timer_get_time();
	bool was_busy = false;
	(void)arg;
	// The fast internal memory is what counts: when it runs out the heap hands out the slow regions.
	ESP_LOGI("cpu", "heap free: %u bytes, of them %u in low-power memory and %u in the 8 KB region",
		 (unsigned)heap_caps_get_free_size(MALLOC_CAP_DEFAULT), (unsigned)heap_caps_get_free_size(MALLOC_CAP_RTCRAM),
		 (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPM));
	cache_cost();
	xTaskCreatePinnedToCore(pf_start, "pf0", 4096, (void *)0, 6, NULL, 0);
	xTaskCreatePinnedToCore(pf_start, "pf1", 4096, (void *)1, 6, NULL, 1);
	for (;;) {
		vTaskDelay(pdMS_TO_TICKS(1000));
		int64_t t1 = esp_timer_get_time();
		uint32_t win = (uint32_t)(t1 - t0), idle_least = 100;
		UBaseType_t n = uxTaskGetSystemState(st, CPUSTAT_TASKS, NULL);
		int o = 0;
		t0 = t1;
		for (UBaseType_t i = 0; i < n; i++) {
			configRUN_TIME_COUNTER_TYPE was = st[i].ulRunTimeCounter;
			for (int k = 0; k < CPUSTAT_TASKS; k++)
				if (prev[k].h == st[i].xHandle)
					was = prev[k].rt;
			uint32_t pct = (uint32_t)((uint64_t)(st[i].ulRunTimeCounter - was) * 100 / (win ? win : 1));
			if (!strncmp(st[i].pcTaskName, "IDLE", 4) && pct < idle_least)
				idle_least = pct;
			if (pct && o < (int)sizeof(line) - 24)
				o += snprintf(line + o, sizeof(line) - (size_t)o, " %s %u", st[i].pcTaskName, (unsigned)pct);
		}
		for (int k = 0; k < CPUSTAT_TASKS; k++) {
			prev[k].h = k < (int)n ? st[k].xHandle : NULL;
			prev[k].rt = k < (int)n ? st[k].ulRunTimeCounter : 0;
		}
		if (idle_least < 75)
			ESP_LOGI("cpu", "%s", line);
		// The profile covers one busy stretch: cleared when it starts, printed when it ends.
		if (idle_least < 40 && !was_busy) {
			pf_pause();
			pf_clear();
			cache_counts_start();
			__atomic_store_n(&s_pf_enabled, 1, __ATOMIC_SEQ_CST);
		}
		if (idle_least >= 40 && was_busy) {
			pf_pause();
			cache_counts_print();
			pf_dump();
		}
		was_busy = idle_least < 40;
	}
}

void profile_start(void)
{
	// Below the cipher worker: printing must wait for the traffic, not the other way round.
	xTaskCreatePinnedToCore(cpustat, "cpustat", 4096, NULL, 3, NULL, 0);
}

#else

void profile_start(void) {}

#endif
