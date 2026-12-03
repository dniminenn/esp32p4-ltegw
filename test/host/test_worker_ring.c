// Exercise the actual shim ring code with two host threads, including counter wrap and output backpressure.
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t TickType_t;
typedef void *TaskHandle_t;
typedef struct { pthread_mutex_t lock; pthread_cond_t ready; bool set; } *SemaphoreHandle_t;
#define portMAX_DELAY UINT32_MAX
#define pdMS_TO_TICKS(ms) (ms)
#define pdTRUE 1
#define pdPASS 1
#define MALLOC_CAP_DMA 0
#define MALLOC_CAP_INTERNAL 0
#define CONFIG_LTEGW_RUST_WORKER_STACK 12288
#define WORKER_PRIO 4
static SemaphoreHandle_t xSemaphoreCreateBinary(void) {
    SemaphoreHandle_t s = calloc(1, sizeof(*s));
    assert(s);
    assert(!pthread_mutex_init(&s->lock, NULL));
    assert(!pthread_cond_init(&s->ready, NULL));
    return s;
}
static int xSemaphoreTake(SemaphoreHandle_t s, TickType_t wait) {
    pthread_mutex_lock(&s->lock);
    while (!s->set && wait == portMAX_DELAY) pthread_cond_wait(&s->ready, &s->lock);
    int got = s->set;
    s->set = false;
    pthread_mutex_unlock(&s->lock);
    return got;
}
static void xSemaphoreGive(SemaphoreHandle_t s) {
    pthread_mutex_lock(&s->lock);
    s->set = true;
    pthread_cond_signal(&s->ready);
    pthread_mutex_unlock(&s->lock);
}
static void vSemaphoreDelete(SemaphoreHandle_t s) {
    pthread_cond_destroy(&s->ready);
    pthread_mutex_destroy(&s->lock);
    free(s);
}
static void vTaskDelay(TickType_t ticks) { (void)ticks; sched_yield(); }
static void *heap_caps_aligned_alloc(size_t a, size_t n, unsigned caps) { (void)caps; return aligned_alloc(a, n); }
static int xTaskCreatePinnedToCore(void (*fn)(void *), const char *name, unsigned stack, void *arg,
                                  unsigned priority, TaskHandle_t *task, unsigned core) {
    (void)fn; (void)name; (void)stack; (void)arg; (void)priority; (void)task; (void)core;
    return 0;
}
static void vcopy_task(int which, uint32_t stack) { (void)which; (void)stack; }
void ltegw_rs_worker(void) { abort(); }
#include "../../components/ltegw_rs/worker_ring.inc"

enum { MAX = 1528, RUNS = 50000 };
static size_t length(uint32_t seq) { return 56 + seq % (MAX - 55); }
static uint8_t byte(uint32_t seq, size_t i) { return (uint8_t)(seq * 17 + i * 31); }
static void *consumer(void *unused) {
    (void)unused;
    for (uint32_t seq = 0; seq < RUNS; seq++) {
        const uint8_t *job;
        uint8_t *out;
        size_t n, cap;
        assert(shim_worker_lease(&job, &n, &out, &cap, UINT32_MAX) == 1);
        assert(n == length(seq) && cap == MAX);
        assert(((uintptr_t)job + 56) % 16 == 0 && ((uintptr_t)out + 12) % 16 == 0);
        for (size_t i = 0; i < n; i++) {
            assert(job[i] == byte(seq, i));
            out[i] = job[i] ^ 0x5a;
        }
        if (seq % 71 == 0) sched_yield();
        shim_worker_finish(n);
    }
    return NULL;
}
int main(void) {
    s_worker_max = MAX;
    assert(ring_make(&s_to_worker, MAX, 3, 8));
    assert(ring_make(&s_from_worker, MAX, 3, 4));
    // Force both queues across UINT32_MAX while slots are in flight: depth three does not divide 2^32.
    s_to_worker.head = s_to_worker.tail = s_from_worker.head = s_from_worker.tail = UINT32_MAX - 50;
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, consumer, NULL));
    uint8_t job[MAX], result[MAX];
    uint32_t sent = 0, got = 0;
    while (got < RUNS) {
        if (sent < RUNS) {
            size_t n = length(sent);
            for (size_t i = 0; i < n; i++) job[i] = byte(sent, i);
            if (ring_put(&s_to_worker, job, n, 0) == 0) sent++;
        }
        int n = ring_get(&s_from_worker, result, sizeof(result), 0);
        if (n > 0) {
            assert((size_t)n == length(got));
            for (int i = 0; i < n; i++) assert(result[i] == (uint8_t)(byte(got, (size_t)i) ^ 0x5a));
            got++;
        } else sched_yield();
    }
    assert(!pthread_join(thread, NULL));
    assert(sent == RUNS && s_to_worker.head == s_to_worker.tail && s_from_worker.head == s_from_worker.tail);
    memset(job, 0xa7, sizeof(job));
    // A full output ring discards a timed-out input and can subsequently recover.
    for (int i = 0; i < 3; i++) assert(ring_put(&s_from_worker, job, MAX, 0) == 0);
    assert(ring_put(&s_to_worker, job, MAX, 0) == 0);
    const uint8_t *input;
    uint8_t *out;
    size_t n, cap;
    assert(shim_worker_lease(&input, &n, &out, &cap, 0) == -1);
    assert(s_to_worker.head == s_to_worker.tail);
    for (int i = 0; i < 3; i++) assert(ring_get(&s_from_worker, result, MAX, 0) == MAX);
    for (int bad = 0; bad < 2; bad++) {
        assert(ring_put(&s_to_worker, job, MAX, 0) == 0);
        assert(shim_worker_lease(&input, &n, &out, &cap, 0) == 1);
        const uint8_t *saved = input;
        shim_worker_finish(bad ? MAX + 1 : 0);
        assert(ring_get(&s_from_worker, result, MAX, 0) == 0);
        for (size_t i = 0; i < MAX; i++) assert(saved[i] == 0);
    }
    ring_drop(&s_to_worker);
    ring_drop(&s_from_worker);
    puts("worker ring: 50000 concurrent jobs, counter wrap, timeout recovery and key wiping ok");
}
