use ltegw_core::wgclock::{WGCLOCK_RESERVE_S, WgClock, tai64n};

#[test]
fn stamps_wait_for_flash_and_never_repeat() {
    // 1_700_000_000 came from flash, the build floor is older, the board has been up 5 s.
    let mut clock = WgClock::new(1_700_000_000, 1_600_000_000, 5);
    assert!(!clock.ready(5));
    let value = clock.need_persist(5).expect("first boot must reserve");
    assert_eq!(value, 1_700_000_000 + WGCLOCK_RESERVE_S);
    // ... write value to flash, then:
    clock.persisted(value);
    assert!(clock.ready(5));
    assert_eq!(clock.need_persist(5), None);

    let first = clock.stamp(5_000_000_000);
    let second = clock.stamp(5_000_000_000);
    assert_eq!(first, (1_700_000_000, 0));
    assert!(second > first);

    clock.set_wall(1_800_000_000, 6);
    assert_eq!(clock.stamp(6_000_000_123), (1_800_000_000, 123));
    assert_eq!(tai64n(1, 2), [0x40, 0, 0, 0, 0, 0, 0, 0x0b, 0, 0, 0, 2]);
}
