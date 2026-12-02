use ltegw_app::phone::*;
use ltegw_core::phonetel::*;

const GOOD: &[u8] = b"v=1\nup=86400\nbl=87\nbt=148\nbv=3828\nbs=2\nplmn=302720\nnt=13\n";

#[test]
fn accepts_and_keeps_the_reading() {
    let mut p = PhoneStatus::new();
    assert!(!p.fresh(0) && p.latest().is_none() && p.reading(0).is_none());
    assert_eq!(p.accept(GOOD, 5000), Accept::Taken);
    let t = p.latest().unwrap();
    assert!(
        t.has(PT_UPTIME)
            && t.v[PT_UPTIME] == 86400
            && t.v[PT_BAT_TEMP] == 148
            && t.v[PT_PLMN] == 302720
    );
    assert_eq!(p.reading(5000).unwrap(), parse(GOOD).unwrap());
    assert_eq!(p.rejects(), 0);
}

#[test]
fn rejects_are_counted_and_keep_the_old_reading() {
    let mut p = PhoneStatus::new();
    // before any reading there is no gap rule
    for (i, bad) in [
        &b""[..],
        b"v=1\n",
        b"v=2\nup=1\n",
        b"junk",
        b"v=1\nup=1\nup=2\n",
        b"v=1\nup=1",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(p.accept(bad, 100), Accept::Rejected, "{bad:?}");
        assert_eq!(p.rejects(), i as u32 + 1);
        assert!(p.latest().is_none() && !p.fresh(100));
    }
    assert_eq!(p.accept(GOOD, 100), Accept::Taken);
    assert_eq!(p.accept(b"v=1\nup=7\n", 20_000), Accept::Taken);
    assert_eq!(p.latest().unwrap().v[PT_UPTIME], 7);
    assert_eq!(p.accept(b"garbage", 40_000), Accept::Rejected);
    assert_eq!(p.rejects(), 7);
    assert_eq!(p.latest().unwrap().v[PT_UPTIME], 7);
    // an oversized text is a reject
    let big = [b'x'; 401];
    assert_eq!(p.accept(&big, 60_000), Accept::Rejected);
}

#[test]
fn at_most_one_per_ten_seconds() {
    let mut p = PhoneStatus::new();
    assert_eq!(p.accept(b"v=1\nup=1\n", 1000), Accept::Taken);
    for t in [1000, 1001, 5000, 10_999] {
        assert_eq!(p.accept(b"v=1\nup=2\n", t), Accept::TooSoon, "{t}");
    }
    assert_eq!(p.latest().unwrap().v[PT_UPTIME], 1);
    // garbage inside the gap is ignored without being counted
    assert_eq!(p.accept(b"junk", 2000), Accept::TooSoon);
    assert_eq!(p.rejects(), 0);
    assert_eq!(p.accept(b"v=1\nup=3\n", 11_000), Accept::Taken);
    assert_eq!(p.latest().unwrap().v[PT_UPTIME], 3);
    // the gap runs from the last accepted text
    assert_eq!(p.accept(b"v=1\nup=4\n", 20_999), Accept::TooSoon);
    assert_eq!(p.accept(b"v=1\nup=4\n", 21_000), Accept::Taken);
}

#[test]
fn fresh_for_three_minutes() {
    let mut p = PhoneStatus::new();
    p.accept(b"v=1\nup=1\n", 1000);
    assert!(p.fresh(1000));
    assert!(p.fresh(1000 + 179_999));
    assert!(!p.fresh(1000 + 180_000));
    assert!(!p.fresh(1000 + 1_000_000));
    assert!(p.reading(1000 + 179_999).is_some());
    assert!(p.reading(1000 + 180_000).is_none());
    // the old reading is still there to look at
    assert!(p.latest().is_some());
    // a new one renews it
    p.accept(b"v=1\nup=2\n", 300_000);
    assert!(p.fresh(300_000 + 179_999));
}

#[test]
fn stale_reading_stays_stale_past_2_pow_32_ms() {
    let mut p = PhoneStatus::new();
    let t0 = 1_000_000u64;
    assert_eq!(p.accept(b"v=1\nup=5\nbl=50\n", t0), Accept::Taken);
    assert!(p.reading(t0 + 60_000).is_some());
    assert!(p.reading(t0 + 400_000).is_none());
    for later in [t0 + (1 << 32), t0 + (1 << 32) + 5_000, t0 + (3 << 32) + 1] {
        assert!(!p.fresh(later) && p.reading(later).is_none());
    }
    // A reading taken late in the first epoch does not make a later one fresh either.
    let t1 = u64::from(u32::MAX) - 3000;
    assert_eq!(p.accept(b"v=1\nup=6\n", t1), Accept::Taken);
    assert!(p.fresh(t1 + 179_999) && !p.fresh(t1 + 180_000));
    assert!(!p.fresh(t1 + (1 << 32)));
}

#[test]
fn reject_counter_wraps_without_panic() {
    let mut p = PhoneStatus::new();
    for _ in 0..1000 {
        p.accept(b"x", 0);
    }
    assert_eq!(p.rejects(), 1000);
}
