// Included by shim.c and the host concurrency test. FreeRTOS and allocator primitives come from the includer.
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
	uint32_t n, slot, lead;
	uint32_t head, tail;
	// Separate physical cursors preserve the slot sequence when the 32-bit counters wrap at a depth of three.
	uint32_t head_slot, tail_slot;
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

static bool ring_make(struct ring *r, uint32_t msg_max, uint32_t depth, uint32_t lead)
{
	// Whole cache lines for each slot, in the main internal memory.
	r->slot = (msg_max + lead + 63) & ~63u;
	r->lead = lead;
	r->n = depth;
	r->head = r->tail = r->waiting = 0;
	r->head_slot = r->tail_slot = 0;
	r->slots = heap_caps_aligned_alloc(64, (size_t)depth * r->slot, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
	// A leased output is exposed as a Rust byte slice over its full capacity, including unwritten bytes.
	if (r->slots)
		memset(r->slots, 0, (size_t)depth * r->slot);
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
	if (ring_make(&s_to_worker, msg_max, depth, 8) && ring_make(&s_from_worker, msg_max, depth, 4) &&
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
	uint32_t i = r->head_slot;
	memcpy(r->slots + (size_t)i * r->slot + r->lead, msg, len);
	r->len[i] = (uint16_t)len;
	r->head_slot = i + 1 == r->n ? 0 : i + 1;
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
	uint32_t i = r->tail_slot;
	size_t len = r->len[i];
	memcpy(out, r->slots + (size_t)i * r->slot + r->lead, len);
	r->tail_slot = i + 1 == r->n ? 0 : i + 1;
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

// Only the worker calls these two functions. A lease keeps the input tail and output head unchanged, so
// the producer cannot overwrite the input and the consumer cannot see a partial result. The slots are separate
// allocations, and the release/acquire pairs in ring_put/ring_get publish all bytes before reuse.
static bool s_worker_leased;

static void worker_release_job(void)
{
	struct ring *r = &s_to_worker;
	uint32_t t = r->tail;
	uint32_t i = r->tail_slot;
	memset(r->slots + (size_t)i * r->slot + r->lead, 0, s_worker_max);
	r->tail_slot = i + 1 == r->n ? 0 : i + 1;
	__atomic_store_n(&r->tail, t + 1, __ATOMIC_RELEASE);
}

int32_t shim_worker_lease(const uint8_t **job, size_t *len, uint8_t **result, size_t *cap, uint32_t result_wait_ms)
{
	*job = NULL;
	*result = NULL;
	*len = *cap = 0;
	struct ring *r = &s_to_worker, *out = &s_from_worker;
	if (s_worker_leased || !r->slots || !out->slots)
		return 0;
	uint32_t t = r->tail;
	if (t == __atomic_load_n(&r->head, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&r->waiting, 1, __ATOMIC_SEQ_CST);
		while (t == __atomic_load_n(&r->head, __ATOMIC_SEQ_CST))
			xSemaphoreTake(r->wake, portMAX_DELAY);
		__atomic_store_n(&r->waiting, 0, __ATOMIC_SEQ_CST);
	}
	uint32_t h = out->head;
	TickType_t left = ticks(result_wait_ms);
	while (h - __atomic_load_n(&out->tail, __ATOMIC_ACQUIRE) >= out->n) {
		if (!left) {
			// Match give's timeout: discard this job so stale output cannot block the input ring forever.
			worker_release_job();
			return -1;
		}
		vTaskDelay(1);
		if (left != portMAX_DELAY)
			left--;
	}
	uint32_t i = r->tail_slot;
	*len = r->len[i];
	*cap = s_worker_max;
	*job = r->slots + (size_t)i * r->slot + r->lead;
	*result = out->slots + (size_t)out->head_slot * out->slot + out->lead;
	s_worker_leased = true;
	return 1;
}

void shim_worker_finish(size_t len)
{
	if (!s_worker_leased)
		return;
	worker_release_job();
	if (len && len <= s_worker_max) {
		struct ring *r = &s_from_worker;
		uint32_t h = r->head;
		uint32_t i = r->head_slot;
		r->len[i] = (uint16_t)len;
		r->head_slot = i + 1 == r->n ? 0 : i + 1;
		__atomic_store_n(&r->head, h + 1, __ATOMIC_SEQ_CST);
		if (__atomic_load_n(&r->waiting, __ATOMIC_SEQ_CST))
			xSemaphoreGive(r->wake);
	}
	s_worker_leased = false;
}
