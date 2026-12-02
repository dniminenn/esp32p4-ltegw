//! The service on TCP 9105, one connection at a time, HTTP/1.0, answer and close.

use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::{IpAddress, IpListenEndpoint, Ipv4Address};

use crate::{
    Config, HTTP_PORT, Host, HttpStats, LOG_MAX, METRICS_MAX, Page, UPDATE_MIN, UpdateError,
    VERSION_MAX, inc,
};

pub(crate) const HEAD_MAX: usize = 1024;
const HDR_ROOM: usize = 128;
pub(crate) const RESP_LEN: usize = HDR_ROOM + LOG_MAX;
const HEAD_MS: u64 = 3_000;
const BODY_MS: u64 = 15_000;
const SEND_MS: u64 = 15_000;
const CLOSE_MS: u64 = 15_000;
const RST_MS: u64 = 1_000;

const OK_PAGE: &[u8] =
    b"HTTP/1.0 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nConnection: close\r\n\r\n";
const OK_TEXT: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n";
const NEED_LEN: &[u8] = b"need Content-Length of an image that fits the slot";
const TRANSFER: &[u8] = b"transfer failed";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Get,
    Post,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Path {
    Metrics,
    Log,
    Version,
    Update,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub method: Method,
    pub path: Path,
    /// None when missing, malformed, repeated, or sent with Transfer-Encoding.
    pub content_length: Option<u64>,
}

fn find(h: &[u8], pat: &[u8]) -> Option<usize> {
    h.windows(pat.len()).position(|w| w == pat)
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

fn number(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 19 {
        return None;
    }
    s.iter().try_fold(0u64, |n, &d| {
        if d.is_ascii_digit() {
            n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
        } else {
            None
        }
    })
}

/// Parses a request head, the bytes before the blank line.
pub(crate) fn parse(head: &[u8]) -> Request {
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let mut words = lines.next().unwrap_or_default().split(|&b| b == b' ');
    let method = match words.next() {
        Some(b"GET") => Method::Get,
        Some(b"POST") => Method::Post,
        _ => Method::Other,
    };
    let path = match words.next() {
        Some(b"/metrics") => Path::Metrics,
        Some(b"/log") => Path::Log,
        Some(b"/version") => Path::Version,
        Some(b"/update") => Path::Update,
        _ => Path::Other,
    };
    let mut len = None;
    let mut bad = false;
    for line in lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        let name = trim(name);
        let value = trim(value.get(1..).unwrap_or_default());
        if name.eq_ignore_ascii_case(b"content-length") {
            bad |= len.is_some();
            len = number(value);
            bad |= len.is_none();
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            bad = true;
        }
    }
    Request {
        method,
        path,
        content_length: if bad { None } else { len },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Head,
    Body { remaining: u32 },
    Send,
    Closing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum After {
    Nothing,
    Served,
    Restart,
}

pub(crate) struct Http<'a> {
    head: &'a mut [u8; HEAD_MAX],
    resp: &'a mut [u8; RESP_LEN],
    phase: Phase,
    head_len: usize,
    admin: bool,
    out: usize,
    out_end: usize,
    after: After,
    deadline: u64,
}

fn put(buf: &mut [u8], at: &mut usize, s: &[u8]) {
    if let Some(d) = buf.get_mut(*at..at.saturating_add(s.len())) {
        d.copy_from_slice(s);
        *at += s.len();
    }
}

fn listen(s: &mut tcp::Socket, cfg: &Config) {
    if !s.is_listening() {
        let ep = IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::from(cfg.ip))),
            port: HTTP_PORT,
        };
        let _ = s.listen(ep);
    }
}

/// The peer sent its FIN and everything before it has been read.
fn peer_closed(s: &tcp::Socket) -> bool {
    !s.can_recv()
        && matches!(
            s.state(),
            State::CloseWait | State::LastAck | State::Closing | State::TimeWait
        )
}

fn discard(s: &mut tcp::Socket) {
    while s.can_recv() {
        if !matches!(s.recv(|b| (b.len(), b.len())), Ok(n) if n > 0) {
            break;
        }
    }
}

impl<'a> Http<'a> {
    pub(crate) fn new(head: &'a mut [u8; HEAD_MAX], resp: &'a mut [u8; RESP_LEN]) -> Self {
        Http {
            head,
            resp,
            phase: Phase::Idle,
            head_len: 0,
            admin: false,
            out: 0,
            out_end: 0,
            after: After::Nothing,
            deadline: 0,
        }
    }

    pub(crate) fn start(&self, s: &mut tcp::Socket, cfg: &Config) {
        listen(s, cfg);
    }

    /// When `step` next has work that is not driven by a received segment.
    pub(crate) fn deadline(&self, s: &tcp::Socket) -> Option<u64> {
        match self.phase {
            Phase::Send if s.can_send() => Some(0),
            Phase::Idle if !s.is_listening() => Some(self.deadline),
            Phase::Idle => None,
            _ => Some(self.deadline),
        }
    }

    pub(crate) fn step<H: Host>(
        &mut self,
        s: &mut tcp::Socket,
        host: &mut H,
        now: u64,
        cfg: &Config,
        st: &mut HttpStats,
    ) {
        if self.phase == Phase::Idle && !self.accept(s, now, cfg) {
            return;
        }
        let state = s.state();
        if self.after == After::Served
            && self.phase == Phase::Closing
            && s.send_queue() == 0
            && !matches!(state, State::Closed | State::Listen)
        {
            self.after = After::Nothing;
            host.reader_served();
        }
        if matches!(state, State::Closed | State::TimeWait | State::Listen) {
            if self.phase == Phase::Head {
                inc(&mut st.head_incomplete);
            }
            self.end(s, host, now, cfg, st);
            return;
        }
        match self.phase {
            Phase::Head => self.read_head(s, host, now, cfg, st),
            Phase::Body { .. } => self.read_body(s, host, now, st),
            _ => {}
        }
        if now >= self.deadline {
            match self.phase {
                Phase::Head => {
                    inc(&mut st.head_timeout);
                    self.close(s, now);
                }
                Phase::Body { .. } => {
                    host.update_abort();
                    inc(&mut st.update_failed);
                    self.reply(now, b"400 Bad Request", TRANSFER);
                }
                Phase::Send | Phase::Closing => {
                    inc(&mut st.aborted);
                    s.abort();
                    self.end(s, host, now, cfg, st);
                }
                Phase::Idle => {}
            }
        }
        if matches!(self.phase, Phase::Send | Phase::Closing) {
            discard(s);
        }
        if self.phase == Phase::Send {
            self.send(s, now);
        }
    }

    /// Picks up a new connection. False while there is none to serve.
    fn accept(&mut self, s: &mut tcp::Socket, now: u64, cfg: &Config) -> bool {
        match s.state() {
            State::Listen => return false,
            // An aborted connection keeps its endpoint until its RST went out.
            State::Closed if s.remote_endpoint().is_some() && now < self.deadline => return false,
            State::Closed | State::TimeWait => {
                listen(s, cfg);
                return false;
            }
            _ => {}
        }
        #[allow(unreachable_patterns)]
        let src = match s.remote_endpoint().map(|e| e.addr) {
            Some(IpAddress::Ipv4(a)) => a.octets(),
            _ => [0; 4],
        };
        // The input filter already admits only these hosts; checked again so the rule does not rest on one place.
        if src == [0; 4] || (src != cfg.metrics_ip && src != cfg.admin_ip) {
            s.abort();
            self.deadline = now.saturating_add(RST_MS);
            return false;
        }
        self.admin = cfg.admin_ip != [0; 4] && src == cfg.admin_ip;
        self.phase = Phase::Head;
        self.head_len = 0;
        self.after = After::Nothing;
        self.deadline = now.saturating_add(HEAD_MS);
        true
    }

    fn end<H: Host>(
        &mut self,
        s: &mut tcp::Socket,
        host: &mut H,
        now: u64,
        cfg: &Config,
        st: &mut HttpStats,
    ) {
        if let Phase::Body { .. } = self.phase {
            host.update_abort();
            inc(&mut st.update_failed);
        }
        if self.after == After::Restart {
            host.restart_requested();
        }
        self.phase = Phase::Idle;
        self.after = After::Nothing;
        self.deadline = now.saturating_add(RST_MS);
        if !(s.state() == State::Closed && s.remote_endpoint().is_some()) {
            listen(s, cfg);
        }
    }

    fn close(&mut self, s: &mut tcp::Socket, now: u64) {
        s.close();
        self.phase = Phase::Closing;
        self.deadline = now.saturating_add(CLOSE_MS);
    }

    fn reply(&mut self, now: u64, status: &[u8], text: &[u8]) {
        let mut at = 0;
        for part in [
            b"HTTP/1.0 ".as_slice(),
            status,
            b"\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
            text,
            b"\n",
        ] {
            put(self.resp.as_mut_slice(), &mut at, part);
        }
        self.out = 0;
        self.out_end = at;
        self.phase = Phase::Send;
        self.deadline = now.saturating_add(SEND_MS);
    }

    fn page<H: Host>(&mut self, host: &mut H, now: u64, what: Page) {
        let (hdr, max) = match what {
            Page::Metrics => (OK_PAGE, METRICS_MAX),
            Page::Log => (OK_PAGE, LOG_MAX),
            Page::Version => (OK_TEXT, VERSION_MAX),
        };
        let body = self
            .resp
            .get_mut(HDR_ROOM..HDR_ROOM + max)
            .unwrap_or_default();
        let mut end = HDR_ROOM + host.render(what, body).min(max);
        if what == Page::Version {
            put(self.resp.as_mut_slice(), &mut end, b"\n");
        }
        let mut start = HDR_ROOM - hdr.len();
        put(self.resp.as_mut_slice(), &mut start, hdr);
        self.out = HDR_ROOM - hdr.len();
        self.out_end = end;
        self.phase = Phase::Send;
        self.after = After::Served;
        self.deadline = now.saturating_add(SEND_MS);
    }

    fn send(&mut self, s: &mut tcp::Socket, now: u64) {
        while self.out < self.out_end && s.can_send() {
            match s.send_slice(self.resp.get(self.out..self.out_end).unwrap_or_default()) {
                Ok(n) if n > 0 => {
                    self.out += n;
                    self.deadline = now.saturating_add(SEND_MS);
                }
                _ => break,
            }
        }
        if self.out >= self.out_end {
            self.close(s, now);
        }
    }

    fn read_head<H: Host>(
        &mut self,
        s: &mut tcp::Socket,
        host: &mut H,
        now: u64,
        cfg: &Config,
        st: &mut HttpStats,
    ) {
        while self.head_len < HEAD_MAX {
            let room = self.head.get_mut(self.head_len..).unwrap_or_default();
            match s.recv_slice(room) {
                Ok(n) if n > 0 => self.head_len += n,
                _ => break,
            }
        }
        let got = self.head.get(..self.head_len).unwrap_or_default();
        let Some(end) = find(got, b"\r\n\r\n") else {
            if self.head_len >= HEAD_MAX {
                inc(&mut st.head_too_large);
                self.close(s, now);
            } else if peer_closed(s) {
                inc(&mut st.head_incomplete);
                self.close(s, now);
            }
            return;
        };
        let req = parse(got.get(..end).unwrap_or_default());
        let body = end + 4;
        match (req.method, req.path) {
            (Method::Get, Path::Metrics) => {
                inc(&mut st.metrics);
                self.page(host, now, Page::Metrics);
            }
            (Method::Get, Path::Log) if self.admin => {
                inc(&mut st.log);
                self.page(host, now, Page::Log);
            }
            (Method::Get, Path::Version) if self.admin => {
                inc(&mut st.version);
                self.page(host, now, Page::Version);
            }
            (Method::Post, Path::Update) if self.admin => {
                self.update(host, now, cfg, st, req.content_length, body)
            }
            _ => {
                inc(&mut st.not_found);
                self.reply(now, b"404 Not Found", b"no");
            }
        }
    }

    fn update<H: Host>(
        &mut self,
        host: &mut H,
        now: u64,
        cfg: &Config,
        st: &mut HttpStats,
        len: Option<u64>,
        body: usize,
    ) {
        let len = match len.map(u32::try_from) {
            Some(Ok(n)) if n >= UPDATE_MIN && n <= cfg.update_max => n,
            _ => {
                inc(&mut st.update_bad_length);
                return self.reply(now, b"400 Bad Request", NEED_LEN);
            }
        };
        if !host.update_begin(len) {
            inc(&mut st.update_open_failed);
            return self.reply(now, b"500 Error", b"could not open the slot");
        }
        let early = self.head.get(body..self.head_len).unwrap_or_default();
        let early = early
            .get(..early.len().min(len as usize))
            .unwrap_or_default();
        if !early.is_empty() && !host.update_write(early) {
            host.update_abort();
            inc(&mut st.update_failed);
            return self.reply(now, b"400 Bad Request", TRANSFER);
        }
        self.phase = Phase::Body {
            remaining: len - early.len() as u32,
        };
        self.deadline = now.saturating_add(BODY_MS);
        if early.len() as u32 == len {
            self.finish_update(host, now, st);
        }
    }

    fn read_body<H: Host>(
        &mut self,
        s: &mut tcp::Socket,
        host: &mut H,
        now: u64,
        st: &mut HttpStats,
    ) {
        let Phase::Body { mut remaining } = self.phase else {
            return;
        };
        while remaining > 0 && s.can_recv() {
            let r = s.recv(|b| {
                let take = b.get(..b.len().min(remaining as usize)).unwrap_or_default();
                let ok = host.update_write(take);
                (take.len(), (take.len(), ok))
            });
            match r {
                Ok((n, true)) if n > 0 => {
                    remaining -= n as u32;
                    self.deadline = now.saturating_add(BODY_MS);
                }
                Ok((_, false)) => {
                    host.update_abort();
                    inc(&mut st.update_failed);
                    return self.reply(now, b"400 Bad Request", TRANSFER);
                }
                _ => break,
            }
        }
        self.phase = Phase::Body { remaining };
        if remaining == 0 {
            self.finish_update(host, now, st);
        } else if peer_closed(s) {
            host.update_abort();
            inc(&mut st.update_failed);
            self.reply(now, b"400 Bad Request", TRANSFER);
        }
    }

    fn finish_update<H: Host>(&mut self, host: &mut H, now: u64, st: &mut HttpStats) {
        let (counter, status, text): (&mut u64, &[u8], &[u8]) = match host.update_finish() {
            Ok(()) => (&mut st.update_ok, b"200 OK", b"accepted, restarting"),
            Err(UpdateError::Transfer) => (&mut st.update_failed, b"400 Bad Request", TRANSFER),
            Err(UpdateError::Refused) => (
                &mut st.update_refused,
                b"403 Forbidden",
                b"image refused: bad signature or not an image",
            ),
            Err(UpdateError::Older) => (
                &mut st.update_older,
                b"409 Conflict",
                b"image is older than the running one",
            ),
            Err(UpdateError::Internal) => (
                &mut st.update_internal,
                b"500 Error",
                b"could not select the new image",
            ),
        };
        inc(counter);
        let ok = status == b"200 OK";
        self.reply(now, status, text);
        if ok {
            self.after = After::Restart;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_line() {
        let r = parse(b"GET /metrics HTTP/1.1\r\nHost: x");
        assert_eq!(
            (r.method, r.path, r.content_length),
            (Method::Get, Path::Metrics, None)
        );
        assert_eq!(parse(b"GET /log HTTP/1.0").path, Path::Log);
        assert_eq!(parse(b"GET /version HTTP/1.0").path, Path::Version);
        assert_eq!(parse(b"POST /update HTTP/1.0").method, Method::Post);
        assert_eq!(parse(b"GET /metrics?x HTTP/1.0").path, Path::Other);
        assert_eq!(parse(b"GET /Metrics HTTP/1.0").path, Path::Other);
        assert_eq!(parse(b"get /metrics HTTP/1.0").method, Method::Other);
        assert_eq!(parse(b"").path, Path::Other);
        assert_eq!(parse(b"GET").path, Path::Other);
        assert_eq!(parse(b"GET  /metrics HTTP/1.0").path, Path::Other);
    }

    #[test]
    fn content_length() {
        let cl = |h: &[u8]| parse(h).content_length;
        assert_eq!(
            cl(b"POST /update HTTP/1.1\r\nContent-Length: 70000"),
            Some(70000)
        );
        assert_eq!(
            cl(b"POST /update HTTP/1.1\r\ncontent-length:70000 "),
            Some(70000)
        );
        assert_eq!(
            cl(b"POST /update HTTP/1.1\r\nCONTENT-LENGTH: \t70000"),
            Some(70000)
        );
        assert_eq!(cl(b"POST /update HTTP/1.1"), None);
        assert_eq!(cl(b"POST /update HTTP/1.1\r\nContent-Length: "), None);
        assert_eq!(cl(b"POST /update HTTP/1.1\r\nContent-Length: 7x"), None);
        assert_eq!(cl(b"POST /update HTTP/1.1\r\nContent-Length: -1"), None);
        assert_eq!(cl(b"POST /update HTTP/1.1\r\nContent-Length: +70000"), None);
        assert_eq!(
            cl(b"POST /update HTTP/1.1\r\nContent-Length: 99999999999999999999"),
            None
        );
        assert_eq!(
            cl(b"POST /update HTTP/1.1\r\nContent-Length: 70000\r\nContent-Length: 70000"),
            None
        );
        assert_eq!(
            cl(b"POST /update HTTP/1.1\r\nContent-Length: 70000\r\nTransfer-Encoding: chunked"),
            None
        );
        assert_eq!(
            cl(b"POST /update HTTP/1.1\r\nX-Content-Length: 70000"),
            None
        );
    }
}
