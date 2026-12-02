//! The gateway power-cycles the phone's port when USB is healthy but the phone is no use, on a simulated board.
mod common;

use common::*;

const MIN: u64 = 60_000;
const CAP: u64 = 30 * MIN;

/// Runs for `ms` and returns the times, in simulated milliseconds since the start, at which the port was powered off.
fn offs(r: &mut Rig, ms: u64) -> Vec<u64> {
    let (start, mut seen) = (now_ms(&r.b), r.b.sim.power_off_calls);
    let end = start + ms;
    let mut at = Vec::new();
    while now_ms(&r.b) < end {
        r.step();
        while seen < r.b.sim.power_off_calls {
            seen += 1;
            at.push(now_ms(&r.b) - start);
        }
    }
    at
}

fn booted() -> Rig {
    let mut r = Rig::boot(Board::provisioned());
    assert!(r.gw.is_some());
    r.b.wait_scale = 25;
    r.bring_up();
    r
}

fn bound(r: &mut Rig) -> bool {
    r.gw().tether.addr() != 0
}

#[test]
fn a_phone_whose_network_goes_silent_is_cycled_at_growing_intervals() {
    let mut r = booted();
    assert!(bound(&mut r));
    r.run_ms(10_000);
    assert_eq!(r.b.sim.power_off_calls, 0);
    r.b.phone.net.mute = true;
    let at = offs(&mut r, 6 * 3600 * 1000);
    // The first reset comes two minutes after the gateway last answered ARP, which was at most 30 s earlier.
    assert!(
        (95_000..=130_000).contains(&at[0]),
        "first reset at {} ms",
        at[0]
    );
    assert!(r.gw().f.drv.stats().reset_requests >= 1);
    // Afterwards the link must be up without a lease for twice as long each time, to the cap.
    for (k, w) in at.windows(2).enumerate() {
        let wait = (240_000u64 << k).min(CAP);
        let gap = w[1] - w[0];
        assert!(
            gap >= wait && gap <= wait + 90_000,
            "reset {} came {gap} ms after the one before, wanted about {wait}",
            k + 1
        );
    }
    assert!(
        at.len() >= 8 && at.len() <= 14,
        "{} resets: {at:?}",
        at.len()
    );
    assert!(r.b.logged("tether unusable"));
}

#[test]
fn a_phone_that_answers_again_after_a_cycle_gets_its_lease_back() {
    let mut r = booted();
    r.b.phone.net.mute = true;
    let at = offs(&mut r, 130_000);
    assert_eq!(at.len(), 1);
    let leases = r.b.phone.net.leases;
    r.b.phone.net.mute = false;
    assert!(r.until(60_000, |r| r.b.phone.net.leases > leases));
    assert!(bound(&mut r));
    // An hour of health causes nothing, and the wait is back to two minutes for the next trouble.
    assert!(offs(&mut r, 3600 * 1000).is_empty());
    r.b.phone.net.mute = true;
    let at = offs(&mut r, 400_000);
    assert!(!at.is_empty() && at[0] <= 150_000, "{at:?}");
}

#[test]
fn a_lease_without_the_gateway_answering_is_cycled() {
    let mut r = Rig::boot(Board::provisioned());
    r.b.wait_scale = 25;
    r.b.phone.net.mute_arp = true;
    assert!(r.until(30_000, |r| r.b.phone.net.leases > 0));
    let at = offs(&mut r, 6 * 3600 * 1000);
    assert!(
        (110_000..=140_000).contains(&at[0]),
        "first reset at {} ms",
        at[0]
    );
    // A lease alone does not shorten the wait: the gateway never answered, so it keeps doubling.
    for (k, w) in at.windows(2).enumerate() {
        let wait = (240_000u64 << k).min(CAP);
        let gap = w[1] - w[0];
        assert!(gap >= wait && gap <= wait + 90_000, "{k}: {gap} vs {wait}");
    }
    // Answering again brings the link back for good.
    r.b.phone.net.mute_arp = false;
    assert!(r.until(2 * CAP, |r| r.gw.as_ref().is_some_and(
        |g| g.f.drv.stats().up && g.tether.gw_age_ms((now_ms(&r.b)) as u32) < 60_000
    )));
    assert!(offs(&mut r, 3600 * 1000).is_empty());
}

#[test]
fn a_connected_device_that_is_never_announced_is_cycled_at_growing_intervals() {
    let mut r = Rig::boot(Board::provisioned());
    r.b.wait_scale = 25;
    r.b.phone.hide = true;
    let at = offs(&mut r, 6 * 3600 * 1000);
    assert!((290_000..=330_000).contains(&at[0]), "{at:?}");
    for (k, w) in at.windows(2).enumerate() {
        let wait = (600_000u64 << k).min(CAP);
        let gap = w[1] - w[0];
        assert!(gap >= wait && gap <= wait + 30_000, "{k}: {gap} vs {wait}");
    }
    assert!(at.len() <= 13, "{at:?}");
    assert_eq!(r.gw().f.drv.stats().attaches, 0);
    // Once the phone is announced it comes up and nothing more is cycled.
    r.b.phone.hide = false;
    assert!(r.until(2 * CAP, |r| r.b.phone.net.leases > 0));
    r.run_ms(10_000);
    assert!(offs(&mut r, 3600 * 1000).is_empty());
}

#[test]
fn a_phone_that_answers_is_never_cycled_over_a_day() {
    let mut r = booted();
    r.b.wait_scale = 100;
    let leases = r.b.phone.net.leases;
    let at = offs(&mut r, 24 * 3600 * 1000);
    assert!(at.is_empty(), "{at:?}");
    assert!(
        r.b.phone.net.leases >= leases + 20,
        "renewals: {}",
        r.b.phone.net.leases - leases
    );
    assert_eq!(r.gw().f.drv.stats().attaches, 1);
    assert_eq!(r.gw().f.drv.stats().reset_requests, 0);
    assert!(bound(&mut r));
}
