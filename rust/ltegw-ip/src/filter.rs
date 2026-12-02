//! What reaches smoltcp. Default deny, ARP is exempt.

use crate::{Config, HTTP_PORT, MAX_FRAME, NTP_LOCAL_PORT};

pub(crate) const ETH_HDR: usize = 14;
pub(crate) const VLAN_HDR: usize = 4;
const TPID: u16 = 0x8100;
const ARP_LEN: usize = 28;

pub(crate) fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(s.try_into().ok()?))
}

fn ip4(b: &[u8], at: usize) -> Option<[u8; 4]> {
    b.get(at..at.checked_add(4)?)?.try_into().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Untag {
    Malformed,
    Vlan,
}

/// Checks the 802.1Q tag and returns where the untagged frame starts. A tagged frame is untagged in place by
/// moving the two addresses up against the payload.
pub(crate) fn untag(frame: &mut [u8], vlan: Option<u16>) -> Result<usize, Untag> {
    if frame.len() < ETH_HDR {
        return Err(Untag::Malformed);
    }
    let tagged = be16(frame, 12) == Some(TPID);
    match vlan {
        None if tagged => Err(Untag::Vlan),
        None if frame.len() > MAX_FRAME => Err(Untag::Malformed),
        None => Ok(0),
        Some(_) if !tagged => Err(Untag::Vlan),
        Some(_) if frame.len() < ETH_HDR + VLAN_HDR || frame.len() > MAX_FRAME + VLAN_HDR => {
            Err(Untag::Malformed)
        }
        Some(vid) => {
            let tci = be16(frame, 14).ok_or(Untag::Malformed)?;
            if tci & 0x0fff != vid {
                return Err(Untag::Vlan);
            }
            frame.copy_within(0..12, VLAN_HDR);
            Ok(VLAN_HDR)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Arp,
    Wg,
    Ntp,
    /// TCP to 9105 from an allowed address; the stack still checks it against the connection.
    Http {
        src: [u8; 4],
        sport: u16,
        syn: bool,
    },
    Echo,
    NotIpv4,
    Malformed,
    Filtered,
}

/// Classifies an untagged frame.
pub(crate) fn classify(f: &[u8], c: &Config) -> Class {
    match be16(f, 12) {
        Some(0x0806) if f.len() >= ETH_HDR + ARP_LEN => Class::Arp,
        Some(0x0806) => Class::Malformed,
        Some(0x0800) => ipv4(f.get(ETH_HDR..).unwrap_or_default(), c),
        Some(_) => Class::NotIpv4,
        None => Class::Malformed,
    }
}

fn ipv4(p: &[u8], c: &Config) -> Class {
    let Some(&vihl) = p.first() else {
        return Class::Malformed;
    };
    let ihl = usize::from(vihl & 15) * 4;
    let total = be16(p, 2).map_or(0, usize::from);
    if p.len() < 20 || vihl >> 4 != 4 || ihl < 20 || total < ihl || total > p.len() {
        return Class::Malformed;
    }
    // Fragments: more-fragments set or a non-zero offset.
    if be16(p, 6).is_none_or(|v| v & 0x3fff != 0) {
        return Class::Filtered;
    }
    let (Some(src), Some(dst), Some(&proto)) = (ip4(p, 12), ip4(p, 16), p.get(9)) else {
        return Class::Malformed;
    };
    if dst != c.ip {
        return Class::Filtered;
    }
    let l4 = p.get(ihl..total).unwrap_or_default();
    match proto {
        17 => {
            let (Some(sport), Some(dport)) = (be16(l4, 0), be16(l4, 2)) else {
                return Class::Malformed;
            };
            if l4.len() < 8 {
                Class::Malformed
            } else if src == c.wg_endpoint.0 && sport == c.wg_endpoint.1 && dport == c.wg_port {
                Class::Wg
            } else if c.ntp_ip.is_some_and(|n| n != [0; 4] && n == src)
                && sport == 123
                && dport == NTP_LOCAL_PORT
            {
                Class::Ntp
            } else {
                Class::Filtered
            }
        }
        6 => {
            let (Some(sport), Some(dport), Some(off), Some(flags)) =
                (be16(l4, 0), be16(l4, 2), l4.get(12), l4.get(13))
            else {
                return Class::Malformed;
            };
            let allowed = src != [0; 4] && (src == c.metrics_ip || src == c.admin_ip);
            if dport != HTTP_PORT || !allowed {
                return Class::Filtered;
            }
            let off = usize::from(off >> 4) * 4;
            if l4.len() < 20 || off < 20 || off > l4.len() {
                return Class::Malformed;
            }
            // SYN without ACK, RST or FIN.
            let syn = flags & 0x17 == 0x02;
            Class::Http { src, sport, syn }
        }
        1 => match (l4.first(), l4.get(1)) {
            _ if l4.len() < 8 => Class::Malformed,
            (Some(8), Some(0)) => Class::Echo,
            _ => Class::Filtered,
        },
        _ => Class::Filtered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const US: [u8; 4] = [198, 18, 0, 2];
    const EP: [u8; 4] = [198, 18, 0, 12];
    const MET: [u8; 4] = [198, 18, 0, 10];
    const ADM: [u8; 4] = [198, 18, 0, 11];
    const NTP: [u8; 4] = [198, 18, 0, 14];
    const BAD: [u8; 4] = [198, 18, 0, 13];

    fn cfg() -> Config {
        Config {
            mac: [2, 0, 0, 0, 0, 2],
            ip: US,
            prefix: 24,
            gateway: [198, 18, 0, 1],
            vlan: None,
            wg_endpoint: (EP, 51820),
            wg_port: 51844,
            metrics_ip: MET,
            admin_ip: ADM,
            ntp_ip: Some(NTP),
            update_max: 4 << 20,
        }
    }

    fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::from([2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 9]);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn ip(src: [u8; 4], dst: [u8; 4], proto: u8, frag: u16, l4: &[u8]) -> Vec<u8> {
        let total = (20 + l4.len()) as u16;
        let mut p = Vec::from([0x45, 0]);
        p.extend_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&[0, 1]);
        p.extend_from_slice(&frag.to_be_bytes());
        p.extend_from_slice(&[64, proto, 0, 0]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(l4);
        eth(0x0800, &p)
    }

    fn udp(sport: u16, dport: u16) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend_from_slice(&sport.to_be_bytes());
        u.extend_from_slice(&dport.to_be_bytes());
        u.extend_from_slice(&[0, 12, 0, 0, 1, 2, 3, 4]);
        u
    }

    fn tcp(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0x10, 0, 0, 0, 0, 0]);
        t
    }

    #[test]
    fn vlan_none() {
        let mut f = ip(EP, US, 17, 0, &udp(51820, 51844));
        assert_eq!(untag(&mut f, None), Ok(0));
        let mut t = f.clone();
        t.splice(12..12, [0x81, 0, 0, 100]);
        assert_eq!(untag(&mut t, None), Err(Untag::Vlan));
        let mut big = eth(0x0800, &[0; 1501]);
        assert_eq!(untag(&mut big, None), Err(Untag::Malformed));
        assert_eq!(untag(&mut [0u8; 13], None), Err(Untag::Malformed));
    }

    #[test]
    fn vlan_some() {
        let plain = ip(EP, US, 17, 0, &udp(51820, 51844));
        let mut f = plain.clone();
        assert_eq!(untag(&mut f, Some(100)), Err(Untag::Vlan));
        // Priority bits are ignored; only the VID counts.
        let mut t = plain.clone();
        t.splice(12..12, [0x81, 0, 0xa0, 100]);
        assert_eq!(untag(&mut t, Some(100)), Ok(4));
        assert_eq!(&t[4..], &plain[..]);
        let mut other = plain.clone();
        other.splice(12..12, [0x81, 0, 0, 73]);
        assert_eq!(untag(&mut other, Some(100)), Err(Untag::Vlan));
        let mut short = Vec::from(&plain[..16]);
        short.splice(12..14, [0x81, 0]);
        assert_eq!(untag(&mut short, Some(100)), Err(Untag::Malformed));
        let mut big = eth(0x8100, &[0; 1505]);
        assert_eq!(untag(&mut big, Some(100)), Err(Untag::Malformed));
        let mut max = eth(0x8100, &[0; 1504]);
        max[14..16].copy_from_slice(&[0, 100]);
        assert_eq!(untag(&mut max, Some(100)), Ok(4));
    }

    #[test]
    fn rules() {
        let c = cfg();
        let k = |f: Vec<u8>| classify(&f, &c);
        assert_eq!(k(ip(EP, US, 17, 0, &udp(51820, 51844))), Class::Wg);
        assert_eq!(k(ip(EP, US, 17, 0, &udp(51821, 51844))), Class::Filtered);
        assert_eq!(k(ip(EP, US, 17, 0, &udp(51820, 51845))), Class::Filtered);
        assert_eq!(k(ip(BAD, US, 17, 0, &udp(51820, 51844))), Class::Filtered);
        assert_eq!(k(ip(NTP, US, 17, 0, &udp(123, 123))), Class::Ntp);
        assert_eq!(k(ip(NTP, US, 17, 0, &udp(124, 123))), Class::Filtered);
        assert_eq!(k(ip(NTP, US, 17, 0, &udp(123, 5000))), Class::Filtered);
        assert_eq!(k(ip(BAD, US, 17, 0, &udp(123, 123))), Class::Filtered);
        let mut no_ntp = cfg();
        no_ntp.ntp_ip = None;
        assert_eq!(
            classify(&ip(NTP, US, 17, 0, &udp(123, 123)), &no_ntp),
            Class::Filtered
        );
        let syn = |src| Class::Http {
            src,
            sport: 40000,
            syn: true,
        };
        assert_eq!(k(ip(MET, US, 6, 0, &tcp(40000, 9105, 0x02))), syn(MET));
        assert_eq!(k(ip(ADM, US, 6, 0, &tcp(40000, 9105, 0x02))), syn(ADM));
        assert_eq!(
            k(ip(ADM, US, 6, 0, &tcp(40000, 9105, 0x12))),
            Class::Http {
                src: ADM,
                sport: 40000,
                syn: false
            }
        );
        assert_eq!(
            k(ip(BAD, US, 6, 0, &tcp(40000, 9105, 0x02))),
            Class::Filtered
        );
        assert_eq!(k(ip(ADM, US, 6, 0, &tcp(40000, 22, 0x02))), Class::Filtered);
        let mut nobody = cfg();
        nobody.admin_ip = [0; 4];
        assert_eq!(
            classify(&ip([0; 4], US, 6, 0, &tcp(40000, 9105, 2)), &nobody),
            Class::Filtered
        );
        assert_eq!(k(ip(BAD, US, 1, 0, &[8, 0, 0, 0, 0, 1, 0, 1])), Class::Echo);
        assert_eq!(
            k(ip(BAD, US, 1, 0, &[13, 0, 0, 0, 0, 1, 0, 1])),
            Class::Filtered
        );
        assert_eq!(
            k(ip(BAD, US, 1, 0, &[0, 0, 0, 0, 0, 1, 0, 1])),
            Class::Filtered
        );
        assert_eq!(k(ip(BAD, US, 1, 0, &[8, 0, 0, 0])), Class::Malformed);
        assert_eq!(k(ip(ADM, US, 47, 0, &[0; 8])), Class::Filtered);
        assert_eq!(k(eth(0x0806, &[0; 28])), Class::Arp);
        assert_eq!(k(eth(0x0806, &[0; 27])), Class::Malformed);
        assert_eq!(k(eth(0x86dd, &[0x60; 40])), Class::NotIpv4);
    }

    #[test]
    fn rejections() {
        let c = cfg();
        let k = |f: Vec<u8>| classify(&f, &c);
        // Wrong destination, broadcast included.
        assert_eq!(
            k(ip(EP, [198, 18, 0, 3], 17, 0, &udp(51820, 51844))),
            Class::Filtered
        );
        assert_eq!(
            k(ip(EP, [198, 18, 0, 255], 17, 0, &udp(51820, 51844))),
            Class::Filtered
        );
        // Fragments: MF, an offset, both. DF alone is fine.
        assert_eq!(
            k(ip(EP, US, 17, 0x2000, &udp(51820, 51844))),
            Class::Filtered
        );
        assert_eq!(
            k(ip(EP, US, 17, 0x0001, &udp(51820, 51844))),
            Class::Filtered
        );
        assert_eq!(
            k(ip(EP, US, 17, 0x2010, &udp(51820, 51844))),
            Class::Filtered
        );
        assert_eq!(k(ip(EP, US, 17, 0x4000, &udp(51820, 51844))), Class::Wg);
        assert_eq!(k(ip(ADM, US, 6, 0x2000, &tcp(1, 9105, 2))), Class::Filtered);
        assert_eq!(
            k(ip(EP, US, 1, 0x0002, &[8, 0, 0, 0, 0, 1, 0, 1])),
            Class::Filtered
        );
        // Truncations and bad headers.
        let good = ip(EP, US, 17, 0, &udp(51820, 51844));
        assert_eq!(k(good[..14 + 19].to_vec()), Class::Malformed);
        assert_eq!(k(good[..14 + 24].to_vec()), Class::Malformed);
        let mut v6 = good.clone();
        v6[14] = 0x65;
        assert_eq!(k(v6), Class::Malformed);
        let mut ihl = good.clone();
        ihl[14] = 0x44;
        assert_eq!(k(ihl), Class::Malformed);
        let mut long = good.clone();
        long[17] += 1;
        assert_eq!(k(long), Class::Malformed);
        let mut opts = good.clone();
        opts[14] = 0x4f;
        assert_eq!(k(opts), Class::Malformed);
        let mut tcp_off = ip(ADM, US, 6, 0, &tcp(1, 9105, 2));
        tcp_off[14 + 20 + 12] = 0x40;
        assert_eq!(k(tcp_off), Class::Malformed);
        let mut tcp_off = ip(ADM, US, 6, 0, &tcp(1, 9105, 2));
        tcp_off[14 + 20 + 12] = 0x60;
        assert_eq!(k(tcp_off), Class::Malformed);
        assert_eq!(
            k(ip(ADM, US, 6, 0, &tcp(1, 9105, 2)[..19])),
            Class::Malformed
        );
        assert_eq!(k(Vec::from([0u8; 13])), Class::Malformed);
    }
}
