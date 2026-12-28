//! The side that answers echo requests. The kernel must not answer them as well,
//! so it also replies to ordinary pings.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Buf;
use gotatun_packet::Packet;
use parking_lot::Mutex;
use tracing::info;

use super::socket::{Message, Receiver, Socket};
use super::window::{Credits, encode_credits};
use super::wire::{self, Echo, Tunnel};

const MAX_SESSIONS: usize = 1024;
const BACKLOG: usize = 512;
const BACKLOG_TIMEOUT: Duration = Duration::from_secs(1);

pub struct Server {
    /// One for IPv4 and possibly one for IPv6.
    sockets: Vec<Socket>,
    start: Instant,
    /// What the network lets us tell clients apart by is the address and the ID. A
    /// NAT may change either at any time; the peer then moves to a new session.
    sessions: Mutex<HashMap<(IpAddr, u16), Arc<Session>>>,
}

/// One client as seen from the network.
pub struct Session {
    addr: IpAddr,
    id: u16,
    state: Mutex<State>,
}

struct State {
    /// The address the client sends to. Replies must come from it.
    local: IpAddr,
    strict: bool,
    last_seq: u16,
    last_seen: Duration,
    credits: Credits,
    /// Waits for credits. Empty whenever credits are left.
    backlog: VecDeque<(Packet, Duration)>,
    dropped: u64,
}

impl Session {
    pub fn addr(&self) -> SocketAddr {
        (self.addr, self.id).into()
    }

    /// Records a request and reports whether packets are waiting for it.
    fn on_request(&self, echo: &Echo, strict: bool, now: Duration) -> bool {
        let mut s = self.state.lock();
        s.local = echo.dst;
        s.strict = strict;
        s.last_seq = echo.seq;
        s.last_seen = now;
        if strict {
            s.credits.push(echo.seq, now);
        } else {
            s.credits.clear();
        }
        !s.backlog.is_empty()
    }

    /// Appends the waiting packets that can be sent now to `out`.
    fn flush(&self, out: &mut Vec<Message>, now: Duration) {
        let mut s = self.state.lock();
        while let Some((_, at)) = s.backlog.front() {
            if now.saturating_sub(*at) > BACKLOG_TIMEOUT {
                s.backlog.pop_front();
                s.dropped += 1;
                continue;
            }
            let Some((seq, credits)) = s.next_reply(now) else { break };
            let (packet, _) = s.backlog.pop_front().unwrap();
            out.push(self.reply(&s, seq, credits, packet));
        }
    }

    /// Appends the packets that can be sent now to `out` and queues the others.
    fn send(&self, out: &mut Vec<Message>, packets: &mut Vec<Packet>, now: Duration) {
        let mut s = self.state.lock();
        for packet in packets.drain(..) {
            if s.backlog.is_empty()
                && let Some((seq, credits)) = s.next_reply(now)
            {
                out.push(self.reply(&s, seq, credits, packet));
            } else if s.backlog.len() < BACKLOG {
                s.backlog.push_back((packet, now));
            } else {
                s.dropped += 1;
            }
        }
    }

    fn reply(&self, s: &State, seq: u16, credits: u8, payload: Packet) -> Message {
        Message {
            to: self.addr,
            from: s.local,
            request: false,
            id: self.id,
            seq,
            tunnel: Some(Tunnel { kind: wire::DATA_REPLY, arg: credits }),
            payload,
        }
    }
}

impl State {
    /// The sequence number and credit report for the next reply, unless it has to
    /// wait for a credit.
    fn next_reply(&mut self, now: Duration) -> Option<(u16, u8)> {
        if self.strict {
            let seq = self.credits.pop(now)?;
            Some((seq, encode_credits(self.credits.len())))
        } else {
            Some((self.last_seq, 0))
        }
    }
}

impl Server {
    pub fn new(v6: bool) -> Result<Self> {
        let mut sockets = vec![Socket::open(false, true, None)?];
        if v6 {
            sockets.push(Socket::open(true, true, None)?);
        }
        Ok(Self { sockets, start: Instant::now(), sessions: Mutex::default() })
    }

    /// The sockets, each of which needs its own thread to receive.
    pub fn sockets(&self) -> &[Socket] {
        &self.sockets
    }

    pub fn send(&self, session: &Session, packets: &mut Vec<Packet>) -> io::Result<()> {
        let mut out = Vec::with_capacity(packets.len());
        session.send(&mut out, packets, self.start.elapsed());
        // The session exists because of a request on the socket for its family.
        self.sockets.iter().find(|s| s.is_v6() == session.addr.is_ipv6()).map_or(Ok(()), |s| s.send(&out))
    }

    /// Blocks for requests on one of the sockets and passes on the WireGuard
    /// messages in them.
    pub fn receive(
        &self,
        socket: &Socket,
        rx: &mut Receiver,
        mut handle: impl FnMut(Packet, &Arc<Session>),
    ) -> io::Result<()> {
        let mut out = Vec::new();
        let mut waiting: Vec<Arc<Session>> = Vec::new();
        let mut last: Option<Arc<Session>> = None;
        let mut time = None;
        rx.receive(socket, |echo, mut packet| {
            if !echo.request {
                return;
            }
            let now = *time.get_or_insert_with(|| self.start.elapsed());
            let answer = |tunnel, payload| Message {
                to: echo.src,
                from: echo.dst,
                request: false,
                id: echo.id,
                seq: echo.seq,
                tunnel,
                payload,
            };
            let Some((tunnel, body)) = wire::split_tunnel(&packet[echo.body..]) else {
                packet.buf_mut().advance(echo.body);
                out.push(answer(None, packet));
                return;
            };
            match tunnel.kind {
                wire::PROBE if body.len() >= wire::probe_body_len(socket.is_v6()) => {
                    let nonce = &body[..wire::PROBE_NONCE_LEN];
                    let reply = Tunnel { kind: wire::PROBE_REPLY, arg: 0 };
                    for _ in 0..wire::PROBE_REPLIES {
                        out.push(answer(Some(reply), Packet::copy_from(nonce)));
                    }
                }
                wire::DATA | wire::POLL => {
                    if last.as_ref().is_none_or(|s| (s.addr, s.id) != (echo.src, echo.id)) {
                        last = Some(self.session(&echo, now));
                    }
                    let session = last.as_ref().unwrap();
                    if session.on_request(&echo, tunnel.arg & wire::FLAG_STRICT != 0, now)
                        && !waiting.iter().any(|s| Arc::ptr_eq(s, session))
                    {
                        waiting.push(session.clone());
                    }
                    if tunnel.kind == wire::DATA {
                        let start = packet.len() - body.len();
                        packet.buf_mut().advance(start);
                        handle(packet, session);
                    }
                }
                _ => {}
            }
        })?;
        for session in waiting {
            session.flush(&mut out, self.start.elapsed());
        }
        socket.send(&out)
    }

    /// Finds or creates the session a request belongs to.
    fn session(&self, echo: &Echo, now: Duration) -> Arc<Session> {
        let mut sessions = self.sessions.lock();
        let key = (echo.src, echo.id);
        if let Some(s) = sessions.get(&key) {
            return s.clone();
        }
        if sessions.len() >= MAX_SESSIONS {
            // Requests are not authenticated yet, so a flood can fill the table.
            // Evicting the longest silent session spares the active ones. A peer
            // that still uses an evicted session keeps it alive by itself.
            let oldest = sessions.iter().min_by_key(|(_, s)| s.state.lock().last_seen).map(|(k, _)| *k);
            sessions.remove(&oldest.unwrap());
        }
        let session = Arc::new(Session {
            addr: echo.src,
            id: echo.id,
            state: Mutex::new(State {
                local: echo.dst,
                strict: true,
                last_seq: echo.seq,
                last_seen: now,
                credits: Credits::default(),
                backlog: VecDeque::new(),
                dropped: 0,
            }),
        });
        sessions.insert(key, session.clone());
        session
    }

    /// Logs every session that was active in the last minute.
    pub fn log_stats(&self) {
        let now = self.start.elapsed();
        for session in self.sessions.lock().values() {
            let s = session.state.lock();
            if now.saturating_sub(s.last_seen) < Duration::from_secs(60) {
                info!(
                    "session {}#{} strict={} credits={} backlog={} dropped={}",
                    session.addr,
                    session.id,
                    s.strict,
                    s.credits.len(),
                    s.backlog.len(),
                    s.dropped
                );
            }
        }
    }
}
