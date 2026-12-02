use ltegw_app::clock::*;
use ltegw_core::wgclock::WGCLOCK_RESERVE_S;

#[test]
fn start_reserves_before_any_stamp() {
    let mut written = Vec::new();
    let c = Clock::start(0, 1000, 50, |v| {
        written.push(v);
        true
    });
    assert_eq!(written, [1000 + WGCLOCK_RESERVE_S]);
    assert!(c.ready(50));
    assert_eq!(c.write_failures(), 0);
    assert_eq!(c.persist_request(), None);
    assert!(!c.wall_set());
}

#[test]
fn start_uses_the_stored_mark_above_the_floor() {
    let mut written = Vec::new();
    let mut c = Clock::start(5000, 1000, 0, |v| {
        written.push(v);
        true
    });
    // the stored mark is the base; the reservation is already past it, no write needed
    assert_eq!(written, [5000 + WGCLOCK_RESERVE_S]);
    let (s, _) = c.stamp(0);
    assert!(s >= 5000);
}

#[test]
fn start_gives_up_after_five_failures() {
    let mut calls = 0;
    let c = Clock::start(0, 1000, 0, |_| {
        calls += 1;
        false
    });
    assert_eq!(calls, 5);
    assert_eq!(c.write_failures(), 5);
    assert!(!c.ready(0));
}

#[test]
fn start_stops_when_covered() {
    let mut calls = 0;
    let c = Clock::start(0, 1000, 0, |_| {
        calls += 1;
        calls > 2
    });
    assert_eq!(calls, 3);
    assert_eq!(c.write_failures(), 2);
    assert!(c.ready(0));
}

#[test]
fn tick_asks_for_a_write_and_the_slow_task_answers() {
    let mut c = Clock::new(0, 1000, 0);
    assert!(!c.ready(0));
    assert_eq!(c.persist_request(), None);
    c.tick(0);
    assert_eq!(c.persist_request(), Some(1000 + WGCLOCK_RESERVE_S));
    // the request stays until answered, even as time passes
    c.tick(1);
    assert_eq!(c.persist_request(), Some(1000 + WGCLOCK_RESERVE_S));
    c.persist_done(true);
    assert_eq!(c.persist_request(), None);
    assert!(c.ready(1));
    assert_eq!(c.write_failures(), 0);
    // nothing more until a tenth of the reservation is left
    c.tick(2);
    assert_eq!(c.persist_request(), None);
    let left = WGCLOCK_RESERVE_S / 10;
    c.tick(WGCLOCK_RESERVE_S - left - 1);
    assert_eq!(c.persist_request(), None);
    c.tick(WGCLOCK_RESERVE_S - left);
    assert_eq!(
        c.persist_request(),
        Some(1000 + WGCLOCK_RESERVE_S - left + WGCLOCK_RESERVE_S)
    );
    // answering with no request is harmless
    c.persist_done(true);
    c.persist_done(false);
    assert_eq!(c.write_failures(), 0);
}

#[test]
fn a_failed_write_is_counted_and_asked_again() {
    let mut c = Clock::new(0, 1000, 0);
    c.tick(0);
    c.persist_done(false);
    assert_eq!(c.write_failures(), 1);
    assert_eq!(c.persist_request(), None);
    assert!(!c.ready(0));
    c.tick(1);
    assert_eq!(c.persist_request(), Some(1001 + WGCLOCK_RESERVE_S));
    c.persist_done(true);
    assert!(c.ready(1));
    assert_eq!(c.write_failures(), 1);
}

#[test]
fn wall_time_is_applied_on_the_next_tick_and_only_forward() {
    let mut c = Clock::new(0, 1000, 0);
    c.tick(0);
    c.persist_done(true);
    let (s0, _) = c.stamp(10_000_000_000);
    assert_eq!(s0, 1010);
    c.set_wall(5_000_000);
    assert!(!c.wall_set());
    let (s1, _) = c.stamp(10_000_000_001);
    assert_eq!(s1, 1010);
    c.tick(11);
    assert!(c.wall_set());
    let (s2, _) = c.stamp(12_000_000_000);
    assert_eq!(s2, 5_000_001);
    // the reservation no longer covers the clock: not ready until a new write is asked for and done
    assert!(!c.ready(12));
    c.tick(12);
    assert_eq!(c.persist_request(), Some(5_000_000 + WGCLOCK_RESERVE_S));
    c.persist_done(true);
    assert!(c.ready(12));
    // an earlier wall time does not move it back but counts as set
    let mut d = Clock::new(0, 1_000_000, 0);
    d.set_wall(500);
    d.tick(0);
    assert!(d.wall_set());
    assert_eq!(d.stamp(0).0, 1_000_000);
}

#[test]
fn absurd_wall_times_are_ignored() {
    let mut c = Clock::new(0, 1000, 0);
    c.set_wall(0x100_0000_0000);
    c.tick(0);
    assert!(!c.wall_set());
    assert_eq!(c.stamp(0).0, 1000);
    c.set_wall(u64::MAX);
    c.tick(1);
    assert!(!c.wall_set());
    c.set_wall(0xff_ffff_ffff);
    c.tick(2);
    assert!(c.wall_set());
    // the last request wins when two arrive within a second
    let mut c = Clock::new(0, 1000, 0);
    c.set_wall(2_000_000);
    c.set_wall(3_000_000);
    c.tick(0);
    assert_eq!(c.stamp(0).0, 3_000_000);
}

#[test]
fn stamps_never_repeat() {
    let mut c = Clock::new(0, 1000, 0);
    let mut last = (0u64, 0u32);
    for i in 0..1000u64 {
        let s = c.stamp((i / 7) * 1_000_000);
        assert!(s > last);
        last = s;
    }
    // even with the monotonic reading going back
    let s = c.stamp(0);
    assert!(s > last);
}
