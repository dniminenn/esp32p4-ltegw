//! Finds the RNDIS, NCM and adb interfaces in a configuration descriptor sent by an untrusted device.
#![forbid(unsafe_code)]

use crate::pktutil::rd16le;

pub const USBDESC_VID: u16 = 0x18d1;
pub const USBDESC_PID: u16 = 0x4ee4;

const DT_CONFIG: u8 = 2;
const DT_INTERFACE: u8 = 4;
const DT_ENDPOINT: u8 = 5;
const DT_CS_INTERFACE: u8 = 0x24;
const CS_ETHERNET: u8 = 0x0f;
const XFER_BULK: u8 = 2;
const XFER_INTR: u8 = 3;

/// Same layout as usbdesc_rndis_t.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsbdescRndis {
    pub config_value: u8,
    pub ctrl_if: u8,
    pub data_if: u8,
    /// Endpoint addresses.
    pub ep_notify: u8,
    pub ep_in: u8,
    pub ep_out: u8,
    pub notify_mps: u16,
    pub bulk_mps: u16,
}

/// Same layout as usbdesc_ncm_t.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsbdescNcm {
    pub config_value: u8,
    pub ctrl_if: u8,
    pub data_if: u8,
    pub data_alt: u8,
    pub ep_notify: u8,
    pub ep_in: u8,
    pub ep_out: u8,
    pub notify_mps: u16,
    pub bulk_mps: u16,
    /// Index of the string descriptor holding the MAC address.
    pub mac_string: u8,
}

/// Same layout as usbdesc_adb_t.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsbdescAdb {
    pub ifnum: u8,
    pub ep_in: u8,
    pub ep_out: u8,
    pub mps: u16,
}

// True when two interface descriptors carry the same interface number and alternate setting. The host library
// resolves a claim to the first of them, which the scans below may have skipped as not theirs. A descriptor that is
// malformed ends the walk; the scans reject it themselves. Quadratic, but a configuration here is at most a few
// hundred bytes.
fn duplicate_interface(cfg: &[u8], total: usize) -> bool {
    let mut pos = 9;
    while pos < total {
        let Some(&dlen) = cfg.get(pos) else {
            return false;
        };
        let dlen = usize::from(dlen);
        if dlen < 2 || dlen > total - pos {
            return false;
        }
        if cfg[pos + 1] == DT_INTERFACE && dlen >= 9 {
            let mut before = 9;
            while before < pos {
                let l = usize::from(cfg[before]);
                if l < 2 {
                    return false;
                }
                if cfg[before + 1] == DT_INTERFACE
                    && l >= 9
                    && cfg[before + 2] == cfg[pos + 2]
                    && cfg[before + 3] == cfg[pos + 3]
                {
                    return true;
                }
                before += l;
            }
        }
        pos += dlen;
    }
    false
}

// Interface whose endpoints are being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Iface {
    Ctrl,
    Data,
}

/// Some only when interface 0 is RNDIS control (e0/01/03, one interrupt-in endpoint) and interface 1 is RNDIS data
/// (0a/00/00, one bulk-in and one bulk-out endpoint of the same packet size). Other interfaces are ignored.
pub fn find_rndis(cfg: &[u8]) -> Option<UsbdescRndis> {
    let (out, ok) = find_rndis_partial(cfg);
    ok.then_some(out)
}

// What usbdesc_find_rndis leaves in *out: on a rejection the fields read before it stay filled in.
pub(crate) fn find_rndis_partial(cfg: &[u8]) -> (UsbdescRndis, bool) {
    let mut out = UsbdescRndis::default();
    let ok = scan(cfg, &mut out);
    (out, ok)
}

fn scan(cfg: &[u8], out: &mut UsbdescRndis) -> bool {
    let mut have_ctrl = false;
    let mut have_data = false;
    let mut cur: Option<Iface> = None;
    let mut eps_left = 0u32;

    if cfg.len() < 9 || cfg[0] != 9 || cfg[1] != DT_CONFIG {
        return false;
    }
    let total = usize::from(rd16le(cfg, 2));
    if total < 9 || total > cfg.len() {
        return false;
    }
    out.config_value = cfg[5];
    if duplicate_interface(cfg, total) {
        return false;
    }

    let mut pos = 9;
    while pos < total {
        let left = total - pos;
        if left < 2 {
            return false;
        }
        let dlen = usize::from(cfg[pos]);
        if dlen < 2 || dlen > left {
            return false;
        }
        let d = &cfg[pos..pos + dlen];
        if d[1] == DT_INTERFACE {
            if dlen < 9 || eps_left != 0 {
                return false;
            }
            cur = None;
            if d[3] == 0 && d[2] == 0 {
                // alternate setting 0 of interface 0
                if have_ctrl || d[4] != 1 || d[5] != 0xe0 || d[6] != 0x01 || d[7] != 0x03 {
                    return false;
                }
                have_ctrl = true;
                cur = Some(Iface::Ctrl);
                eps_left = 1;
            } else if d[3] == 0 && d[2] == 1 {
                if have_data || d[4] != 2 || d[5] != 0x0a || d[6] != 0x00 || d[7] != 0x00 {
                    return false;
                }
                have_data = true;
                cur = Some(Iface::Data);
                eps_left = 2;
            } else if d[2] <= 1 {
                return false; // alternate settings on our interfaces are not expected
            }
        } else if d[1] == DT_ENDPOINT
            && let Some(iface) = cur
        {
            if dlen < 7 || eps_left == 0 {
                return false;
            }
            let addr = d[2];
            let xfer = d[3] & 3;
            let mps = rd16le(d, 4) & 0x7ff;
            if addr & 0x0f == 0 || addr & 0x70 != 0 {
                return false;
            }
            if iface == Iface::Ctrl {
                if xfer != XFER_INTR || addr & 0x80 == 0 || !(8..=64).contains(&mps) {
                    return false;
                }
                out.ep_notify = addr;
                out.notify_mps = mps;
            } else {
                if xfer != XFER_BULK || (mps != 512 && mps != 64) {
                    return false;
                }
                if out.bulk_mps != 0 && out.bulk_mps != mps {
                    return false;
                }
                out.bulk_mps = mps;
                if addr & 0x80 != 0 {
                    if out.ep_in != 0 {
                        return false;
                    }
                    out.ep_in = addr;
                } else {
                    if out.ep_out != 0 {
                        return false;
                    }
                    out.ep_out = addr;
                }
            }
            eps_left -= 1;
        }
        pos += dlen;
    }
    if !have_ctrl
        || !have_data
        || eps_left != 0
        || out.ep_notify == 0
        || out.ep_in == 0
        || out.ep_out == 0
    {
        return false;
    }
    if out.ep_notify == out.ep_in {
        return false;
    }
    out.ctrl_if = 0;
    out.data_if = 1;
    true
}

/// Some when the configuration has one CDC NCM function: a control interface (02/0d/00, one interrupt-in endpoint,
/// an Ethernet functional descriptor) followed by its data interface (0a/00/01) whose alternate setting 1 has one
/// bulk-in and one bulk-out endpoint. Other interfaces are ignored.
pub fn find_ncm(cfg: &[u8]) -> Option<UsbdescNcm> {
    let mut out = UsbdescNcm::default();
    scan_ncm(cfg, &mut out).then_some(out)
}

// out must come in zeroed. On a rejection the fields read before it stay filled in, as in C.
pub(crate) fn scan_ncm(cfg: &[u8], out: &mut UsbdescNcm) -> bool {
    let mut cur: Option<Iface> = None;
    let mut have_ctrl = false;
    let mut have_data = false;
    let mut eps_left = 0u32;

    if cfg.len() < 9 || cfg[0] != 9 || cfg[1] != DT_CONFIG {
        return false;
    }
    let total = usize::from(rd16le(cfg, 2));
    if total < 9 || total > cfg.len() {
        return false;
    }
    out.config_value = cfg[5];
    if duplicate_interface(cfg, total) {
        return false;
    }

    let mut pos = 9;
    while pos < total {
        let left = total - pos;
        if left < 2 {
            return false;
        }
        let dlen = usize::from(cfg[pos]);
        if dlen < 2 || dlen > left {
            return false;
        }
        let d = &cfg[pos..pos + dlen];
        if d[1] == DT_INTERFACE {
            if dlen < 9 || eps_left != 0 {
                return false;
            }
            cur = None;
            if d[5] == 0x02 && d[6] == 0x0d && d[7] == 0x00 && d[3] == 0 {
                if have_ctrl || d[4] != 1 {
                    return false;
                }
                have_ctrl = true;
                out.ctrl_if = d[2];
                cur = Some(Iface::Ctrl);
                eps_left = 1;
            } else if have_ctrl && u16::from(d[2]) == u16::from(out.ctrl_if) + 1 && d[3] == 1 {
                // The data interface is the one right after its control interface; setting 1 carries the endpoints.
                if have_data || d[4] != 2 || d[5] != 0x0a || d[6] != 0x00 || d[7] != 0x01 {
                    return false;
                }
                have_data = true;
                out.data_if = d[2];
                out.data_alt = 1;
                cur = Some(Iface::Data);
                eps_left = 2;
            }
        } else if d[1] == DT_CS_INTERFACE && cur == Some(Iface::Ctrl) {
            if dlen >= 13 && d[2] == CS_ETHERNET {
                out.mac_string = d[3];
            }
        } else if d[1] == DT_ENDPOINT
            && let Some(iface) = cur
        {
            if dlen < 7 || eps_left == 0 {
                return false;
            }
            let addr = d[2];
            let xfer = d[3] & 3;
            let mps = rd16le(d, 4) & 0x7ff;
            if addr & 0x0f == 0 || addr & 0x70 != 0 {
                return false;
            }
            if iface == Iface::Ctrl {
                if xfer != XFER_INTR || addr & 0x80 == 0 || !(8..=64).contains(&mps) {
                    return false;
                }
                out.ep_notify = addr;
                out.notify_mps = mps;
            } else {
                if xfer != XFER_BULK || (mps != 512 && mps != 64) {
                    return false;
                }
                if out.bulk_mps != 0 && out.bulk_mps != mps {
                    return false;
                }
                out.bulk_mps = mps;
                if addr & 0x80 != 0 {
                    if out.ep_in != 0 {
                        return false;
                    }
                    out.ep_in = addr;
                } else {
                    if out.ep_out != 0 {
                        return false;
                    }
                    out.ep_out = addr;
                }
            }
            eps_left -= 1;
        }
        pos += dlen;
    }
    have_ctrl
        && have_data
        && eps_left == 0
        && out.ep_notify != 0
        && out.ep_in != 0
        && out.ep_out != 0
        && out.mac_string != 0
        && out.ep_notify != out.ep_in
}

/// Some when the configuration has exactly one adb interface (ff/42/01) with one bulk-in and one bulk-out endpoint.
pub fn find_adb(cfg: &[u8]) -> Option<UsbdescAdb> {
    let mut out = UsbdescAdb::default();
    scan_adb(cfg, &mut out).then_some(out)
}

// out must come in zeroed. On a rejection the fields read before it stay filled in, as in C.
pub(crate) fn scan_adb(cfg: &[u8], out: &mut UsbdescAdb) -> bool {
    let mut have = false;
    let mut cur = false;
    let mut eps_left = 0u32;

    if cfg.len() < 9 || cfg[0] != 9 || cfg[1] != DT_CONFIG {
        return false;
    }
    let total = usize::from(rd16le(cfg, 2));
    if total < 9 || total > cfg.len() {
        return false;
    }
    if duplicate_interface(cfg, total) {
        return false;
    }
    let mut pos = 9;
    while pos < total {
        let left = total - pos;
        if left < 2 {
            return false;
        }
        let dlen = usize::from(cfg[pos]);
        if dlen < 2 || dlen > left {
            return false;
        }
        let d = &cfg[pos..pos + dlen];
        if d[1] == DT_INTERFACE {
            if dlen < 9 || eps_left != 0 {
                return false;
            }
            cur = false;
            if d[5] == 0xff && d[6] == 0x42 && d[7] == 0x01 {
                if have || d[3] != 0 || d[4] != 2 {
                    return false;
                }
                have = true;
                cur = true;
                out.ifnum = d[2];
                eps_left = 2;
            }
        } else if d[1] == DT_ENDPOINT && cur {
            if dlen < 7 || eps_left == 0 {
                return false;
            }
            let addr = d[2];
            let mps = rd16le(d, 4) & 0x7ff;
            if d[3] & 3 != XFER_BULK
                || addr & 0x0f == 0
                || addr & 0x70 != 0
                || (mps != 512 && mps != 64)
            {
                return false;
            }
            if out.mps != 0 && out.mps != mps {
                return false;
            }
            out.mps = mps;
            if addr & 0x80 != 0 {
                if out.ep_in != 0 {
                    return false;
                }
                out.ep_in = addr;
            } else {
                if out.ep_out != 0 {
                    return false;
                }
                out.ep_out = addr;
            }
            eps_left -= 1;
        }
        pos += dlen;
    }
    have && eps_left == 0 && out.ep_in != 0 && out.ep_out != 0
}
